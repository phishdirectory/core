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
    stub_threads(thread("301", name: "Fake bank"))
    stub_message("301", "Got this: hxxps://evil-bank[.]example/login and +14155551234")
    stub_replies

    assert_enqueued_jobs 2, only: PhishCheckJob do
      run_intake
    end

    intake = Report::Intake.find_by!(source: "discord", external_id: "301")
    assert_equal "checking", intake.status
    assert_equal "user-1", intake.author_id
    assert_equal %w[url phone_number], intake.observables.map { |entry| entry["kind"] }
    assert Phish::Url.exists?(url: "https://evil-bank.example/login")
    assert_empty @replies, "no reply before the checks are done"
  end

  test "reads only threads of the report forum and each post once" do
    stub_threads(thread("301"), thread("302", parent_id: "999"))
    message = stub_message("301", "evil.example")
    stub_replies

    run_intake
    run_intake

    assert_requested message, times: 1
    assert_equal [ "301" ], Report::Intake.pluck(:external_id)
  end

  test "takes at most a few new posts per run" do
    count = DiscordReportIntakeJob::POSTS_PER_RUN + 2
    threads = (1..count).map { |i| thread((400 + i).to_s) }
    stub_threads(*threads)
    threads.each { |t| stub_message(t["id"], "nothing to see") }
    stub_replies

    run_intake

    assert_equal DiscordReportIntakeJob::POSTS_PER_RUN, Report::Intake.count
    assert_equal (401..405).map(&:to_s), Report::Intake.order(:external_id).pluck(:external_id)
  end

  test "ignores a post that a bot wrote" do
    stub_threads(thread("301"))
    stub_message("301", "https://evil.example/", bot: true)
    stub_replies

    run_intake

    assert_equal "ignored", Report::Intake.sole.status
    assert_not Phish::Url.exists?
    assert_empty @replies
  end

  test "replies once to a post with nothing to check" do
    stub_threads(thread("301", name: "help"))
    stub_message("301", "someone called me <@123> @everyone")
    stub_replies

    run_intake
    run_intake

    assert_equal 1, @replies["301"].size
    reply = @replies["301"].sole
    assert_equal({ "parse" => [] }, reply["allowed_mentions"])
    assert_includes reply["content"], "I found no URL"
    assert_not_includes reply["content"], "@everyone"
    assert_equal "empty", Report::Intake.sole.status
  end

  test "replies with the defanged verdict of each value once the checks are done" do
    stub_threads(thread("301"))
    stub_message("301", "https://evil.example/login and ceo@evil-mail.example")
    stub_replies
    run_intake

    url = Phish::Url.find_by!(url: "https://evil.example/login")
    url.record_check!(verdict: "phishing", confidence: 0.93, details: {})
    email = Phish::Email.find_by!(email: "ceo@evil-mail.example")
    email.record_check!(verdict: "clean", confidence: 0.7, details: {})

    run_intake

    content = @replies["301"].sole["content"]
    assert_includes content, "`hxxps://evil[.]example/login` (URL): **phishing**, 93% confidence"
    assert_includes content, "`ceo@evil-mail[.]example` (email): **clean**, 70% confidence"
    assert_not_includes content, "evil.example"
    assert_equal "answered", Report::Intake.sole.status
  end

  test "after the longest wait replies with what is known" do
    stub_threads(thread("301"))
    stub_message("301", "evil.example and other-evil.example")
    stub_replies
    run_intake
    Phish::Domain.find_by!(domain: "evil.example").record_check!(verdict: "phishing", confidence: 0.9, details: {})

    travel DiscordReportIntakeJob::MAX_WAIT + 1.minute do
      Phish::Domain.find_by!(domain: "evil.example").update_columns(last_checked_at: Time.current)
      run_intake
    end

    content = @replies["301"].sole["content"]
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
    stub_threads(thread("301"))
    stub_message("301", "nothing here")
    stub_request(:post, "#{API}/channels/301/messages")
      .to_return({ status: 429, body: { retry_after: 1 }.to_json, headers: { "Content-Type" => "application/json" } },
                 { status: 200, body: "{}", headers: { "Content-Type" => "application/json" } })

    run_intake
    assert_nil Report::Intake.sole.replied_at

    run_intake
    assert_not_nil Report::Intake.sole.replied_at
  end

  test "does nothing while the flag is off" do
    Flipper.disable(DiscordReportIntakeJob::FLAG)
    threads = stub_threads(thread("301"))

    run_intake

    assert_not_requested threads
  end

  test "does nothing without the bot credentials" do
    threads = stub_threads(thread("301"))

    DiscordReportIntakeJob.perform_now

    assert_not_requested threads
    assert_nil DiscordReportIntakeJob.settings
  end

  private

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

  def stub_message(thread_id, content, bot: false)
    author = { "id" => "user-1", "username" => "reporter" }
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
