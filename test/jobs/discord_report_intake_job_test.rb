# frozen_string_literal: true

require "test_helper"

class DiscordReportIntakeJobTest < ActiveJob::TestCase
  API = DiscordBot::API
  SETTINGS = { bot_token: "test-bot-token", guild_id: "100", report_channel_id: "200" }.freeze

  setup do
    Flipper.enable(DiscordReportIntakeJob::FLAG)
    @replies = {}
  end

  teardown do
    Flipper.disable(DiscordReportIntakeJob::FLAG)
  end

  test "runs in the low priority queue" do
    assert_equal "low_priority", DiscordReportIntakeJob.new.queue_name
  end

  test "records a new post and checks the values in it" do
    stub_threads(thread(post_id(301), name: "Fake bank"))
    stub_message(post_id(301), "Got this: hxxps://evil-bank[.]example/login and +14155551234")
    stub_replies

    assert_enqueued_jobs 2, only: PhishCheckJob do
      run_intake
    end

    intake = Report::Intake.find_by!(source: "discord", external_id: post_id(301))
    assert_equal "checking", intake.status
    assert_equal "user-1", intake.author_id
    assert_equal %w[url phone_number], intake.observables.map { |entry| entry["kind"] }
    assert Phish::Url.exists?(url: "https://evil-bank.example/login")
    assert_empty @replies, "no reply before the checks are done"
  end

  test "reads only threads of the report forum and each post once" do
    stub_threads(thread(post_id(301)), thread(post_id(302), parent_id: "999"))
    message = stub_message(post_id(301), "evil.example")
    stub_replies

    run_intake
    run_intake

    assert_requested message, times: 1
    assert_equal [ post_id(301) ], Report::Intake.pluck(:external_id)
  end

  test "takes at most a few new posts per run" do
    count = DiscordReportIntakeJob::POSTS_PER_RUN + 2
    threads = (1..count).map { |i| thread(post_id(400 + i)) }
    stub_threads(*threads)
    threads.each { |t| stub_message(t["id"], "nothing to see") }
    stub_replies

    run_intake

    assert_equal DiscordReportIntakeJob::POSTS_PER_RUN, Report::Intake.count
    assert_equal (401..405).map { |n| post_id(n) }, Report::Intake.order(:external_id).pluck(:external_id)
  end

  test "ignores a post that a bot wrote" do
    stub_threads(thread(post_id(301)))
    stub_message(post_id(301), "https://evil.example/", bot: true)
    stub_replies

    run_intake

    assert_equal "ignored", Report::Intake.sole.status
    assert_not Phish::Url.exists?
    assert_empty @replies
  end

  test "replies once to a post with nothing to check" do
    stub_threads(thread(post_id(301), name: "help"))
    stub_message(post_id(301), "someone called me <@123> @everyone")
    stub_replies

    run_intake
    run_intake

    assert_equal 1, @replies[post_id(301)].size
    reply = @replies[post_id(301)].sole
    assert_equal({ "parse" => [] }, reply["allowed_mentions"])
    assert_includes reply["content"], "I found no URL"
    assert_not_includes reply["content"], "@everyone"
    assert_equal "empty", Report::Intake.sole.status
  end

  test "replies with the defanged verdict of each value once the checks are done" do
    stub_threads(thread(post_id(301)))
    stub_message(post_id(301), "https://evil.example/login and ceo@evil-mail.example")
    stub_replies
    run_intake

    url = Phish::Url.find_by!(url: "https://evil.example/login")
    url.record_check!(verdict: "phishing", confidence: 0.93, details: {})
    email = Phish::Email.find_by!(email: "ceo@evil-mail.example")
    email.record_check!(verdict: "clean", confidence: 0.7, details: {})

    run_intake

    content = @replies[post_id(301)].sole["content"]
    assert_includes content, "`hxxps://evil[.]example/login` (URL): **phishing**, 93% confidence"
    assert_includes content, "`ceo@evil-mail[.]example` (email): **clean**, 70% confidence"
    assert_not_includes content, "evil.example"
    assert_equal "answered", Report::Intake.sole.status
  end

  test "after the longest wait replies with what is known" do
    stub_threads(thread(post_id(301)))
    stub_message(post_id(301), "evil.example and other-evil.example")
    stub_replies
    run_intake
    Phish::Domain.find_by!(domain: "evil.example").record_check!(verdict: "phishing", confidence: 0.9, details: {})

    travel DiscordReportIntakeJob::MAX_WAIT + 1.minute do
      Phish::Domain.find_by!(domain: "evil.example").update_columns(last_checked_at: Time.current)
      run_intake
    end

    content = @replies[post_id(301)].sole["content"]
    assert_includes content, "`evil[.]example` (domain): **phishing**, 90% confidence"
    assert_includes content, "`other-evil[.]example` (domain): still being checked"
  end

  test "stops the run when Discord rate limits it" do
    stub_request(:get, "#{API}/guilds/100/threads/active")
      .to_return(status: 429, body: { retry_after: 2.5, global: false }.to_json, headers: { "Content-Type" => "application/json" })

    assert_nothing_raised { run_intake }
    assert_equal 0, Report::Intake.count
  end

  test "a rate limited reply is sent on a later run" do
    stub_threads(thread(post_id(301)))
    stub_message(post_id(301), "nothing here")
    stub_request(:post, "#{API}/channels/#{post_id(301)}/messages")
      .to_return({ status: 429, body: { retry_after: 1 }.to_json, headers: { "Content-Type" => "application/json" } },
                 { status: 200, body: "{}", headers: { "Content-Type" => "application/json" } })

    run_intake
    assert_nil Report::Intake.sole.replied_at

    run_intake
    assert_not_nil Report::Intake.sole.replied_at
  end

  test "runs one at a time and drops an overlapping run" do
    assert_equal 1, DiscordReportIntakeJob.concurrency_limit
    assert_equal :discard, DiscordReportIntakeJob.concurrency_on_conflict
    assert_equal "DiscordReportIntakeJob/DiscordReportIntakeJob", DiscordReportIntakeJob.new.concurrency_key
  end

  test "reads the time of a post from its snowflake id" do
    assert_equal Time.utc(2015, 1, 1), DiscordReportIntakeJob.snowflake_time(0)
    at = Time.utc(2026, 12, 19, 12, 0, 0)
    assert_in_delta at, DiscordReportIntakeJob.snowflake_time(post_id(7, at: at)), 0.001
  end

  test "ignores a post older than a day without reading it" do
    old_id = post_id(1, at: 25.hours.ago)
    stub_threads(thread(old_id))
    message = stub_message(old_id, "https://evil.example/")
    stub_replies

    run_intake

    assert_not_requested message
    assert_equal "ignored", Report::Intake.sole.status
    assert_empty @replies
  end

  test "checks at most three posts of one author per hour" do
    threads = (1..5).map { |i| thread(post_id(i)) }
    stub_threads(*threads)
    threads.each_with_index { |t, i| stub_message(t["id"], "evil-#{i}.example") }
    stub_message(threads.last["id"], "evil-other.example", author_id: "user-2")
    stub_replies

    run_intake

    statuses = Report::Intake.order(:external_id).pluck(:status)
    assert_equal %w[checking checking checking ignored checking], statuses
    assert_not Phish::Domain.exists?(domain: "evil-3.example")
  end

  test "a server error only skips the post" do
    stub_threads(thread(post_id(1)), thread(post_id(2)))
    stub_request(:get, "#{API}/channels/#{post_id(1)}/messages/#{post_id(1)}").to_return(status: 500, body: "{}")
    stub_message(post_id(2), "evil.example")
    stub_replies

    run_intake

    assert_equal({ post_id(2) => "checking" }, Report::Intake.pluck(:external_id, :status).to_h)
  end

  test "a missing permission or a wrong token stops reading posts and records nothing" do
    [ 401, 403 ].each do |status|
      WebMock.reset!
      stub_threads(thread(post_id(1)), thread(post_id(2)))
      stub_request(:get, "#{API}/channels/#{post_id(1)}/messages/#{post_id(1)}").to_return(status: status, body: "{}")
      second = stub_message(post_id(2), "evil.example")
      stub_replies

      run_intake

      assert_not_requested second
      assert_equal 0, Report::Intake.count, "HTTP #{status} must not record a post"
    end
  end

  test "old posts and posts over an author's limit do not use the run's slots" do
    old = (1..10).map { |i| thread(post_id(i, at: 30.hours.ago)) }
    busy = (1..10).map { |i| thread(post_id(100 + i)).merge("owner_id" => "busy") }
    3.times { |i| Report::Intake.create!(source: "discord", external_id: "busy-#{i}", author_id: "busy", status: "answered", replied_at: Time.current) }
    fresh = thread(post_id(500)).merge("owner_id" => "someone")
    stub_threads(*old, *busy, fresh)
    message = stub_message(fresh["id"], "evil.example", author_id: "someone")
    stub_replies

    run_intake

    assert_requested message, times: 1
    assert_equal "checking", Report::Intake.find_by(external_id: fresh["id"]).status
    assert_equal 20, Report::Intake.where(status: "ignored").count
    assert_equal 13, Report::Intake.where(author_id: "busy").count
  end

  test "a reply the bot may not send is tried again, and a wrong token stops the replies" do
    forbidden = Report::Intake.create!(source: "discord", external_id: post_id(1), status: "empty", created_at: 2.minutes.ago)
    stub_threads
    stub_request(:post, "#{API}/channels/#{forbidden.external_id}/messages").to_return(status: 403, body: "{}")

    run_intake

    assert_nil forbidden.reload.replied_at
    assert_not_nil forbidden.reply_attempted_at

    WebMock.reset!
    stub_threads
    stub_request(:post, "#{API}/channels/#{forbidden.external_id}/messages").to_return(status: 401, body: "{}")

    run_intake

    assert_nil forbidden.reload.replied_at
  end

  test "a reply whose answer timed out is not sent again" do
    intake = Report::Intake.create!(source: "discord", external_id: post_id(1), status: "empty")
    stub_threads
    stub_request(:post, "#{API}/channels/#{intake.external_id}/messages").to_raise(Net::ReadTimeout)

    run_intake

    assert_not_nil intake.reload.replied_at
  end

  test "a rate limit while taking posts still sends the replies that are owed" do
    intake = Report::Intake.create!(source: "discord", external_id: post_id(1), status: "empty")
    stub_request(:get, "#{API}/guilds/100/threads/active")
      .to_return(status: 429, body: { retry_after: 2 }.to_json, headers: { "Content-Type" => "application/json" })
    stub_replies

    run_intake

    assert_equal 1, @replies[post_id(1)].size
    assert_not_nil intake.reload.replied_at
  end

  test "a value that fails to go in does not stop the others" do
    stub_threads(thread(post_id(1)))
    stub_message(post_id(1), "first-evil.example and second-evil.example")
    stub_replies
    original = Phish::Domain.method(:observe)
    failing = ->(value) { value == "first-evil.example" ? raise(ActiveRecord::StatementInvalid, "boom") : original.call(value) }

    Phish::Domain.stub(:observe, failing) { run_intake }

    assert Phish::Domain.exists?(domain: "second-evil.example")
    assert_equal "checking", Report::Intake.sole.status
  end

  test "says so when none of the values could be checked" do
    Report::Intake.create!(source: "discord", external_id: post_id(1), status: "checking",
                           observables: [ { "kind" => "domain", "value" => "never-stored.example" } ])
    stub_threads
    stub_replies

    run_intake

    assert_equal "I found values in this post, but I could not check them.", @replies[post_id(1)].sole["content"]
  end

  test "keeps a long reply inside one Discord message" do
    urls = (1..10).map { |i| "https://evil-#{i}.example/#{"a" * 400}" }
    urls.each { |url| Phish::Url.create!(url: url).record_check!(verdict: "phishing", confidence: 0.9, details: {}) }
    Report::Intake.create!(source: "discord", external_id: post_id(1), status: "checking",
                           observables: urls.map { |url| { "kind" => "url", "value" => url } })
    stub_threads
    stub_replies

    run_intake

    content = @replies[post_id(1)].sole["content"]
    assert_operator content.length, :<=, DiscordReportIntakeJob::MAX_REPLY_LENGTH
    hidden = content[/and (\d+) more\z/, 1].to_i
    assert_operator hidden, :>, 0
    assert_equal 10 - hidden, content.lines.count { |line| line.start_with?("- ") }
  end

  test "sends a nonce with each reply" do
    intake = Report::Intake.create!(source: "discord", external_id: post_id(1), status: "empty")
    stub_threads
    stub_replies

    run_intake

    reply = @replies[post_id(1)].sole
    assert_equal true, reply["enforce_nonce"]
    assert_equal intake.id.delete("-").first(25), reply["nonce"]
  end

  test "a refused reply is final and a server error is tried again after the others" do
    count = DiscordReportIntakeJob::REPLIES_PER_RUN + 1
    intakes = (1..count).map do |i|
      Report::Intake.create!(source: "discord", external_id: post_id(i), status: "empty", created_at: (count - i).minutes.ago)
    end
    refused, *failing = intakes.first(DiscordReportIntakeJob::REPLIES_PER_RUN)
    stub_threads
    stub_request(:post, "#{API}/channels/#{refused.external_id}/messages").to_return(status: 400, body: "{}")
    failing.each { |intake| stub_request(:post, "#{API}/channels/#{intake.external_id}/messages").to_return(status: 502, body: "{}") }
    last = stub_request(:post, "#{API}/channels/#{intakes.last.external_id}/messages")
      .to_return(status: 200, body: { id: "1" }.to_json, headers: { "Content-Type" => "application/json" })

    run_intake

    assert_not_nil refused.reload.replied_at
    assert failing.all? { |intake| intake.reload.replied_at.nil? && intake.reply_attempted_at.present? }
    assert_not_requested last

    run_intake

    assert_requested last, times: 1
    assert_not_nil intakes.last.reload.replied_at
  end

  test "does nothing while the flag is off" do
    Flipper.disable(DiscordReportIntakeJob::FLAG)
    threads = stub_threads(thread(post_id(301)))

    run_intake

    assert_not_requested threads
  end

  test "does nothing without the bot credentials" do
    threads = stub_threads(thread(post_id(301)))

    DiscordReportIntakeJob.perform_now

    assert_not_requested threads
    assert_nil DiscordReportIntakeJob.settings
  end

  private

  # A thread id that Discord made a moment ago.
  def post_id(n, at: nil)
    at ||= (@now ||= Time.current)
    ((((at.to_f * 1000).to_i - DiscordReportIntakeJob::DISCORD_EPOCH_MS) << 22) + n).to_s
  end

  def run_intake
    DiscordReportIntakeJob.stub(:settings, SETTINGS) { DiscordReportIntakeJob.perform_now }
  end

  def thread(id, name: "Report", parent_id: SETTINGS[:report_channel_id])
    { "id" => id, "parent_id" => parent_id, "name" => name, "type" => 11 }
  end

  def stub_threads(*threads)
    stub_request(:get, "#{API}/guilds/#{SETTINGS[:guild_id]}/threads/active")
      .with(headers: { "Authorization" => "Bot #{SETTINGS[:bot_token]}" })
      .to_return(status: 200, body: { threads: threads, members: [] }.to_json, headers: { "Content-Type" => "application/json" })
  end

  def stub_message(thread_id, content, bot: false, author_id: "user-1")
    author = { "id" => author_id, "username" => "reporter" }
    author["bot"] = true if bot
    stub_request(:get, "#{API}/channels/#{thread_id}/messages/#{thread_id}")
      .to_return(status: 200, body: { id: thread_id, content: content, author: author }.to_json,
                 headers: { "Content-Type" => "application/json" })
  end

  # Keeps every reply posted, by thread id.
  def stub_replies
    stub_request(:post, %r{\A#{Regexp.escape(API)}/channels/\d+/messages\z}).to_return do |request|
      thread_id = request.uri.path[%r{/channels/(\d+)/messages}, 1]
      (@replies[thread_id] ||= []) << JSON.parse(request.body)
      { status: 200, body: { id: "reply" }.to_json, headers: { "Content-Type" => "application/json" } }
    end
  end
end
