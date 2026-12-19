# frozen_string_literal: true

require "test_helper"

class PhishingFeedJobTest < ActiveJob::TestCase
  WEBHOOK_URL = "https://discord.com/api/webhooks/123/test-token"

  setup do
    Flipper.enable(PhishingFeedJob::FLAG)
  end

  teardown do
    Flipper.disable(PhishingFeedJob::FLAG)
  end

  test "runs in the low priority queue" do
    assert_equal "low_priority", PhishingFeedJob.new.queue_name
  end

  test "posts a new high confidence phishing verdict as a defanged embed" do
    verdict = phishing_domain("login.evil-bank.com").verdict
    request = stub_discord

    run_feed

    assert_requested request, times: 1
    body = posted_bodies.first
    assert_equal "phish.directory", body["username"]
    assert_equal({ "parse" => [] }, body["allowed_mentions"])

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
    phishing_record(Phish::Url, "https://evil.example/login.php")
    phishing_record(Phish::Email, "ceo@evil.example")
    phishing_record(Phish::PhoneNumber, "+14155551234")
    stub_discord

    run_feed

    embeds = posted_bodies.first["embeds"].index_by { |embed| embed["title"] }
    assert_equal "`hxxps://evil[.]example/login.php`", embeds["Phishing URL"]["description"]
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

  test "sends ten embeds per message" do
    12.times { |i| phishing_domain("batch-#{i}-#{SecureRandom.hex(3)}.com") }
    request = stub_discord

    run_feed

    assert_requested request, times: 2
    assert_equal [ 10, 2 ], posted_bodies.map { |body| body["embeds"].size }
    assert_equal 0, PhishingFeedJob.pending_verdicts.count
  end

  test "caps the messages of one run" do
    limit = PhishingFeedJob::EMBEDS_PER_MESSAGE * PhishingFeedJob::MESSAGES_PER_RUN
    (limit + 1).times { |i| phishing_domain("cap-#{i}-#{SecureRandom.hex(3)}.com") }
    request = stub_discord

    run_feed

    assert_requested request, times: PhishingFeedJob::MESSAGES_PER_RUN
    assert_equal 1, PhishingFeedJob.pending_verdicts.count
  end

  test "marks only the verdicts of a message that Discord accepted" do
    12.times { |i| phishing_domain("refused-#{i}-#{SecureRandom.hex(3)}.com") }
    stub_discord(400, 204)

    run_feed

    assert_equal 10, PhishingFeedJob.pending_verdicts.count
  end

  test "stops the run when Discord rate limits it" do
    12.times { |i| phishing_domain("limited-#{i}-#{SecureRandom.hex(3)}.com") }
    request = stub_discord(429)

    run_feed

    assert_requested request, times: 1
    assert_equal 12, PhishingFeedJob.pending_verdicts.count
  end

  test "stops the run when Discord cannot be reached" do
    phishing_domain("timeout-#{SecureRandom.hex(3)}.com")
    stub_request(:post, WEBHOOK_URL).to_timeout

    assert_nothing_raised { run_feed }
    assert_equal 1, PhishingFeedJob.pending_verdicts.count
  end

  test "does nothing while the flag is off" do
    Flipper.disable(PhishingFeedJob::FLAG)
    phishing_domain("flag-off-#{SecureRandom.hex(3)}.com")
    request = stub_discord

    run_feed

    assert_not_requested request
  end

  test "does nothing without a webhook url" do
    phishing_domain("no-url-#{SecureRandom.hex(3)}.com")
    request = stub_discord

    run_feed(url: nil)

    assert_not_requested request
  end

  private

  def run_feed(url: WEBHOOK_URL)
    PhishingFeedJob.stub(:webhook_url, url) { PhishingFeedJob.perform_now }
  end

  # Answers each post with the next status, the last one from then on, and
  # keeps every body posted.
  def stub_discord(*statuses)
    statuses = [ 204 ] if statuses.empty?
    @posted_bodies = []
    stub_request(:post, WEBHOOK_URL).to_return do |request|
      @posted_bodies << JSON.parse(request.body)
      { status: statuses[[ @posted_bodies.size, statuses.size ].min - 1], body: "{}" }
    end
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
