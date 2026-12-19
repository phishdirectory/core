# frozen_string_literal: true

require "test_helper"

# A protection decides the verdict, so a change to one checks the protected
# record again at once. Without this, a protected site kept its phishing
# verdict until its next check, up to 4 hours later.
class Phish::ProtectionRefreshTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  setup do
    @admin = create_test_user(access_level: :admin)
    @domain = Phish::Domain.create!(domain: "refresh-#{SecureRandom.hex(3)}.com",
                                    verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9),
                                    last_checked_at: Time.current)
  end

  def protect(value = @domain.domain, type: "Phish::Domain")
    Phish::Protection.create!(protectable_type: type, protectable_value: value, protected_by: @admin)
  end

  # The protection queues one ProtectionRefreshJob, which finds the records
  # and queues their checks.
  def refreshing(&block)
    perform_enqueued_jobs(only: ProtectionRefreshJob, &block)
  end

  test "adding a protection queues a check of the protected record, even when its verdict is fresh" do
    assert_enqueued_with(job: PhishCheckJob, args: [ "domain", @domain.id ]) { refreshing { protect } }
  end

  test "removing a protection queues a check of the record" do
    protection = protect
    clear_enqueued_jobs

    assert_enqueued_with(job: PhishCheckJob, args: [ "domain", @domain.id ]) { refreshing { protection.discard! } }
  end

  test "a protection of a value with no record queues nothing" do
    assert_no_enqueued_jobs(only: PhishCheckJob) { refreshing { protect("never-seen-#{SecureRandom.hex(3)}.com") } }
  end

  test "a change of the reason only queues nothing" do
    protection = protect
    clear_enqueued_jobs

    assert_no_enqueued_jobs(only: PhishCheckJob) { refreshing { protection.update!(reason: "Known company") } }
  end

  test "the queued check makes the verdict protected" do
    perform_enqueued_jobs(only: [ ProtectionRefreshJob, PhishCheckJob ]) { protect }

    assert_equal "protected", @domain.reload.verdict.classification
  end

  test "after the protection is gone, a check that learns nothing does not keep the verdict protected" do
    perform_enqueued_jobs(only: [ ProtectionRefreshJob, PhishCheckJob ]) { protect }
    protection = Phish::Protection.kept.find_by!(protectable_value: @domain.domain)
    protection.discard!

    @domain.reload.record_check!(verdict: "unknown", confidence: 0.0, details: { service_results: [] })

    assert_equal "unknown", @domain.reload.verdict.classification
  end

  test "undiscarding a protection queues a check" do
    protection = protect
    protection.discard!
    clear_enqueued_jobs

    assert_enqueued_with(job: PhishCheckJob, args: [ "domain", @domain.id ]) { refreshing { protection.undiscard } }
  end

  test "an edit of the value queues the old record and the new one" do
    other = Phish::Domain.create!(domain: "other-#{SecureRandom.hex(3)}.com")
    protection = protect
    clear_enqueued_jobs

    refreshing { protection.update!(protectable_value: other.domain) }

    assert_enqueued_with(job: PhishCheckJob, args: [ "domain", @domain.id ])
    assert_enqueued_with(job: PhishCheckJob, args: [ "domain", other.id ])
  end

  test "a URL protection queues the URL record, and the shortened URLs that lead to it" do
    url = Phish::Url.create!(url: "https://refresh-#{SecureRandom.hex(3)}.com/login")
    short = Phish::Url.create!(url: "https://bit.ly/#{SecureRandom.hex(3)}", expanded_url: url.url)

    refreshing { protect(url.url, type: "Phish::Url") }

    assert_enqueued_with(job: PhishCheckJob, args: [ "url", url.id ])
    assert_enqueued_with(job: PhishCheckJob, args: [ "url", short.id ])
  end

  test "a protection of a shortened URL makes its verdict protected, though the vendors are asked about the destination" do
    short = Phish::Url.create!(url: "https://bit.ly/#{SecureRandom.hex(3)}", expanded_url: "https://dest-#{SecureRandom.hex(3)}.com/x")

    no_expansion = Struct.new(:destination) { def expanded? = false }.new(nil)

    Phish::LinkShortener.stub(:expand, no_expansion) do
      perform_enqueued_jobs(only: [ ProtectionRefreshJob, PhishCheckJob ]) { protect(short.url, type: "Phish::Url") }
    end

    assert_equal "protected", short.reload.verdict.classification
  end

  test "a check that started before the protection writes protected, not its vendor answer" do
    result = Phish::AggregatorService.new.send(:finish, verdict: "phishing", confidence: 0.9, details: { service_results: [] })
    protect
    clear_enqueued_jobs

    @domain.reload.send(:apply_check!, result)

    assert_equal "protected", @domain.reload.verdict.classification
  end

  test "a protected answer from a check that started before the removal writes nothing" do
    perform_enqueued_jobs(only: [ ProtectionRefreshJob, PhishCheckJob ]) { protect }
    stale = Phish::AggregatorService.new.check(Phish::Domain, @domain.domain)
    Phish::Protection.kept.find_by!(protectable_value: @domain.domain).discard!
    @domain.reload.verdict.update!(classification: "phishing")

    @domain.reload.send(:apply_check!, stale)

    assert_equal "phishing", @domain.reload.verdict.classification
  end

  test "a protection change finds the records in a job, so a slow lookup does not hold up the request" do
    assert_enqueued_with(job: ProtectionRefreshJob) { protect }
    assert_no_enqueued_jobs(only: PhishCheckJob)
  end

  test "a lookup that fails is reported and does not fail the protection change" do
    ProtectionRefreshJob.stub(:perform_later, ->(*) { raise ActiveJob::EnqueueError, "queue down" }) do
      assert_nothing_raised { protect }
    end

    assert Phish::Protection.kept.exists?(protectable_value: @domain.domain)
  end

  test "a late vendor answer for a protected shortened URL writes protected, not the vendor verdict" do
    short = Phish::Url.create!(url: "https://bit.ly/#{SecureRandom.hex(3)}", expanded_url: "https://dest-#{SecureRandom.hex(3)}.com/x",
                               verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))
    protect(short.url, type: "Phish::Url")

    short.reload.recheck!("virustotal")

    assert_equal "protected", short.reload.verdict.classification
  end

  test "a late answer after the protection is gone does not write a stale protected outcome" do
    protection = protect
    protection.discard!
    stale = Phish::AggregatorService.new.protected_outcome(Phish::Domain, @domain.domain, protection)
    aggregator = Phish::AggregatorService.new
    aggregator.define_singleton_method(:recheck) { |*, **| stale }

    @domain.reload.send(:rescore!, "virustotal", nil, late_scan: false, aggregator: aggregator)

    assert_equal "phishing", @domain.reload.verdict.classification
  end
end
