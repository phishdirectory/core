# frozen_string_literal: true

require "test_helper"

class PhishingFeedJobTest < ActiveJob::TestCase
  SETTINGS = { bot_token: "test-bot-token", phishing_feed_channel_id: "500" }.freeze
  MESSAGES_URL = "#{DiscordBot::API}/channels/500/messages".freeze
  CROSSPOST_URL = %r{\A#{Regexp.escape(DiscordBot::API)}/channels/500/messages/\d+/crosspost\z}

  setup do
    Flipper.enable(PhishingFeedJob::FLAG)
  end

  teardown do
    Flipper.disable(PhishingFeedJob::FLAG)
  end

  test "runs in the low priority queue" do
    assert_equal "low_priority", PhishingFeedJob.new.queue_name
  end

  test "runs one at a time and drops an overlapping run" do
    assert_equal 1, PhishingFeedJob.concurrency_limit
    assert_equal :discard, PhishingFeedJob.concurrency_on_conflict
    assert_equal "PhishingFeedJob/PhishingFeedJob", PhishingFeedJob.new.concurrency_key
  end

  test "posts a new high confidence phishing verdict as a defanged embed and crossposts it" do
    verdict = phishing_domain("login.evil-bank.com").verdict
    request = stub_discord
    crosspost = stub_crosspost

    run_feed

    assert_requested request, times: 1
    assert_requested :post, "#{MESSAGES_URL}/900/crosspost", times: 1
    assert_requested crosspost, times: 1
    assert_requested :post, MESSAGES_URL, headers: { "Authorization" => "Bot test-bot-token" }
    body = posted_bodies.first
    assert_equal({ "parse" => [] }, body["allowed_mentions"])
    assert_equal true, body["enforce_nonce"]
    assert_equal verdict.id.delete("-").first(25), body["nonce"]
    assert_operator body["nonce"].length, :<=, 25

    embed = body["embeds"].sole
    assert_equal "Phishing domain", embed["title"]
    assert_equal "`login[.]evil-bank[.]com`", embed["description"]
    assert_equal 0xfa114e, embed["color"]
    assert_equal "phish.directory", embed.dig("footer", "text")
    assert_equal [ "Confidence", "95%" ], embed["fields"][0].values_at("name", "value")
    assert_equal [ "Sources agreed", "2" ], embed["fields"][1].values_at("name", "value")
    assert_not_includes body.to_json, "login.evil-bank.com"
    assert_not_nil verdict.reload.feed_posted_at
  end

  test "titles every kind and never shows a live value" do
    phishing_record(Phish::Url, "https://admin:hunter2@evil.example/login.php?token=secret#me@example.org")
    phishing_record(Phish::Email, "ceo@evil.example")
    phishing_record(Phish::PhoneNumber, "+14155551234")
    stub_discord

    run_feed

    embeds = posted_bodies.first["embeds"].index_by { |embed| embed["title"] }
    assert_equal "`hxxps://evil[.]example/login.php`", embeds["Phishing URL"]["description"]
    %w[hunter2 admin token secret me@example].each { |part| assert_not_includes posted_bodies.first.to_json, part }
    assert_equal "`ceo@evil[.]example`", embeds["Phishing email"]["description"]
    assert_equal "`+14155551234`", embeds["Phishing phone number"]["description"]
  end

  test "skips trusted source, low confidence, old, already posted and non phishing verdicts" do
    trusted = Phish::Domain.create!(domain: "trusted-#{SecureRandom.hex(3)}.com")
    trusted.record_trusted_verdict!(classification: "phishing", confidence: 1.0, source: "FishFish")
    phishing_domain("low-#{SecureRandom.hex(3)}.com", confidence: 0.6)
    phishing_domain("old-#{SecureRandom.hex(3)}.com").verdict.update_columns(updated_at: 2.hours.ago)
    phishing_domain("posted-#{SecureRandom.hex(3)}.com").verdict.update_columns(feed_posted_at: 1.minute.ago)
    phishing_domain("clean-#{SecureRandom.hex(3)}.com", classification: "clean")
    request = stub_discord

    run_feed

    assert_not_requested request
    assert_nil trusted.verdict.reload.feed_posted_at
  end

  test "skips a verdict that an authoritative source decided" do
    domain = Phish::Domain.create!(domain: "fishfish-#{SecureRandom.hex(3)}.com")
    # The shape Phish::Scoring#authoritative_outcome returns.
    domain.record_check!(
      verdict: "phishing",
      confidence: 0.95,
      details: {
        service_results: [ { "service" => "fish_fish", "verdict" => "phishing", "confidence" => 0.95 } ],
        services_checked: 1,
        authoritative_source: "fish_fish",
        reason: "Authoritative source detection"
      }
    )
    request = stub_discord

    run_feed

    assert_not_requested request
    assert_equal 0, PhishingFeedJob.pending_verdicts.count
  end

  test "a verdict without a kept record does not take a place in the message" do
    10.times { |i| phishing_domain("gone-#{i}-#{SecureRandom.hex(3)}.com").discard }
    kept = phishing_domain("kept-#{SecureRandom.hex(3)}.com")
    stub_discord

    run_feed

    assert_equal [ "`#{Defang.host(kept.domain)}`" ], posted_bodies.sole["embeds"].map { |embed| embed["description"] }
  end

  test "sends one message of at most ten embeds per run" do
    12.times { |i| phishing_domain("batch-#{i}-#{SecureRandom.hex(3)}.com") }
    request = stub_discord
    stub_crosspost

    run_feed

    assert_requested request, times: 1
    assert_equal [ 10 ], posted_bodies.map { |body| body["embeds"].size }
    assert_equal 2, PhishingFeedJob.pending_verdicts.count

    run_feed

    assert_equal [ 10, 2 ], posted_bodies.map { |body| body["embeds"].size }
    assert_equal 0, PhishingFeedJob.pending_verdicts.count
  end

  test "keeps a full message well under the embed character limit" do
    10.times { |i| phishing_record(Phish::Url, "https://evil-#{i}.example/#{"a" * 1500}") }
    stub_discord

    run_feed

    embeds = posted_bodies.sole["embeds"]
    assert_equal 10, embeds.size
    assert embeds.all? { |embed| embed["description"].length <= PhishingFeedJob::MAX_VALUE_LENGTH + 2 }
    total = embeds.sum do |embed|
      embed["title"].length + embed["description"].length + embed.dig("footer", "text").length +
        embed["fields"].sum { |field| field["name"].length + field["value"].length }
    end
    assert_operator total, :<, 5000
  end

  test "a message that Discord refuses is marked posted so it does not block the feed" do
    11.times { |i| phishing_domain("refused-#{i}-#{SecureRandom.hex(3)}.com") }
    stub_discord(400)

    run_feed

    assert_equal 1, PhishingFeedJob.pending_verdicts.count
  end

  test "a server error stops the run without marking" do
    phishing_domain("broken-#{SecureRandom.hex(3)}.com")
    stub_discord(502)

    assert_nothing_raised { run_feed }
    assert_equal 1, PhishingFeedJob.pending_verdicts.count
  end

  test "a rate limit stops the run without marking" do
    3.times { |i| phishing_domain("limited-#{i}-#{SecureRandom.hex(3)}.com") }
    request = stub_discord(429)

    run_feed

    assert_requested request, times: 1
    assert_equal 3, PhishingFeedJob.pending_verdicts.count
  end

  test "stops the run when Discord cannot be reached" do
    phishing_domain("timeout-#{SecureRandom.hex(3)}.com")
    stub_request(:post, MESSAGES_URL).to_timeout

    assert_nothing_raised { run_feed }
    assert_equal 1, PhishingFeedJob.pending_verdicts.count
  end

  test "a wrong token, a missing permission or a wrong channel marks nothing" do
    [ 401, 403, 404 ].each do |status|
      verdict = phishing_domain("setup-#{status}-#{SecureRandom.hex(3)}.com").verdict
      @posted_bodies = nil
      WebMock.reset!
      stub_discord(status)

      run_feed

      assert_nil verdict.reload.feed_posted_at, "HTTP #{status} must not mark the verdict posted"
      verdict.update_columns(feed_posted_at: Time.current)
    end
  end

  test "an answer that timed out marks the verdicts, so they are not published twice" do
    verdict = phishing_domain("read-timeout-#{SecureRandom.hex(3)}.com").verdict
    stub_request(:post, MESSAGES_URL).to_raise(Net::ReadTimeout)

    assert_nothing_raised { run_feed }
    assert_not_nil verdict.reload.feed_posted_at
  end

  test "sends the User-Agent Discord asks bots for" do
    phishing_domain("agent-#{SecureRandom.hex(3)}.com")
    stub_discord

    run_feed

    assert_requested :post, MESSAGES_URL, headers: { "User-Agent" => %r{\ADiscordBot \(https://phish\.directory, } }
  end

  test "a failed crosspost is logged and the message is not sent again" do
    verdict = phishing_domain("no-publish-#{SecureRandom.hex(3)}.com").verdict
    request = stub_discord
    stub_request(:post, CROSSPOST_URL).to_return(status: 403, body: { message: "Missing Access" }.to_json,
                                                 headers: { "Content-Type" => "application/json" })

    assert_nothing_raised { run_feed }
    run_feed

    assert_requested request, times: 1
    assert_not_nil verdict.reload.feed_posted_at
  end

  test "does nothing while the flag is off" do
    Flipper.disable(PhishingFeedJob::FLAG)
    phishing_domain("flag-off-#{SecureRandom.hex(3)}.com")
    request = stub_discord

    run_feed

    assert_not_requested request
  end

  test "does nothing without the bot credentials" do
    phishing_domain("no-bot-#{SecureRandom.hex(3)}.com")
    request = stub_discord

    run_feed(settings: nil)

    assert_not_requested request
  end

  test "the backfill marks existing phishing verdicts as posted" do
    require Rails.root.join("db/migrate/20261219130000_add_feed_posted_at_to_verdicts").to_s
    verdict = phishing_domain("existing-#{SecureRandom.hex(3)}.com").verdict
    verdict.update_columns(updated_at: 3.days.ago)
    clean = phishing_domain("existing-clean-#{SecureRandom.hex(3)}.com", classification: "clean").verdict

    AddFeedPostedAtToVerdicts.new.backfill_posted_at(batch_size: 1)

    assert_in_delta verdict.updated_at, verdict.reload.feed_posted_at, 1.second
    assert_nil clean.reload.feed_posted_at
  end

  private

  def run_feed(settings: SETTINGS)
    PhishingFeedJob.stub(:settings, settings) { PhishingFeedJob.perform_now }
  end

  # Answers each message with the next status, the last one from then on,
  # and keeps every body posted. A created message gets id 900.
  def stub_discord(*statuses)
    statuses = [ 200 ] if statuses.empty?
    @posted_bodies ||= []
    @crosspost ||= stub_crosspost
    stub_request(:post, MESSAGES_URL).to_return do |request|
      @posted_bodies << JSON.parse(request.body)
      status = statuses[[ @posted_bodies.size, statuses.size ].min - 1]
      body = status == 200 ? { id: "900" } : { message: "error", retry_after: 1 }
      { status: status, body: body.to_json, headers: { "Content-Type" => "application/json" } }
    end
  end

  def stub_crosspost
    stub_request(:post, CROSSPOST_URL)
      .to_return(status: 200, body: { id: "900" }.to_json, headers: { "Content-Type" => "application/json" })
  end

  def posted_bodies = @posted_bodies

  def phishing_domain(domain, **options)
    phishing_record(Phish::Domain, domain, **options)
  end

  def phishing_record(model, value, confidence: 0.95, classification: "phishing")
    model.create!(model.observed_attribute => value).tap do |record|
      record.record_check!(
        verdict: classification,
        confidence: confidence,
        details: {
          service_results: [
            { "service" => "a", "verdict" => classification, "confidence" => confidence },
            { "service" => "b", "verdict" => classification, "confidence" => confidence },
            { "service" => "c", "verdict" => "clean", "confidence" => 0.2 }
          ]
        }
      )
    end
  end
end
