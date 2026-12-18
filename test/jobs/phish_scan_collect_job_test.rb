# frozen_string_literal: true

require "test_helper"

class PhishScanCollectJobTest < ActiveJob::TestCase
  # Stands in for a vendor that scans asynchronously, so the job can be tested
  # without driving the whole Cloudflare HTTP surface.
  class CollectableService
    attr_reader :calls

    def initialize(result)
      @result = result
      @calls = []
    end

    def service_name = "cloudflare_radar"

    def collect(scan_id:, kind:, key:)
      @calls << { scan_id: scan_id, kind: kind, key: key }
      raise @result if @result.is_a?(Exception)

      @result
    end
  end

  setup do
    @domain = Phish::Domain.create!(domain: "collected.com")
  end

  def scan_result(verdict, confidence)
    {
      service: "cloudflare_radar",
      verdict: verdict,
      confidence: confidence,
      details: { domain: "collected.com", scan_id: "scan-abc" },
      checked_at: Time.current
    }
  end

  def collect(service, record_id: @domain.id, attempt: 1, checked_at: Time.current)
    Phish::ServiceFactory.stub(:build, service) do
      PhishScanCollectJob.perform_now(
        record_type: "domain", record_id: record_id,
        service_name: "cloudflare_radar", scan_id: "scan-abc", attempt: attempt, checked_at: checked_at
      )
    end
  end

  def scoring(&)
    Phish::Scoring.stub(:new, Phish::Scoring.new({ min_confidence: 0.3, default_weight: 1.0, weights: {} }), &)
  end

  test "writes the collected verdict onto the record" do
    scoring { collect(CollectableService.new(scan_result("phishing", 0.9))) }

    @domain.reload
    assert_equal "phishing", @domain.verdict.classification
    assert_equal 0.9, @domain.verdict.confidence_score
  end

  test "passes the scan id and the record's value to the vendor" do
    service = CollectableService.new(scan_result("clean", 0.6))

    collect(service)

    assert_equal [ { scan_id: "scan-abc", kind: "domain", key: "collected.com" } ], service.calls
  end

  test "reschedules itself when the scan is still not ready" do
    assert_enqueued_with(job: PhishScanCollectJob) do
      collect(CollectableService.new(nil))
    end
  end

  test "gives up after the last attempt rather than rescheduling forever" do
    assert_no_enqueued_jobs only: PhishScanCollectJob do
      collect(CollectableService.new(nil), attempt: PhishScanCollectJob::MAX_ATTEMPTS)
    end
  end

  test "does nothing when the record is gone" do
    service = CollectableService.new(scan_result("phishing", 0.9))

    assert_nothing_raised { collect(service, record_id: SecureRandom.uuid) }

    assert_empty service.calls
  end

  # Regression (74ef746): a record with no verdict yet is the normal case for
  # a first check. A late answer must save a verdict that has a
  # classification, and a late "unknown" must not fail or write anything.
  test "gives a record that has no verdict a classification" do
    scoring { collect(CollectableService.new(scan_result("suspicious", 0.75))) }

    assert_equal "suspicious", @domain.reload.verdict&.classification
  end

  test "a late unknown on a record without a verdict writes nothing" do
    assert_nothing_raised { collect(CollectableService.new(scan_result("unknown", 0.0))) }

    assert_nil @domain.reload.verdict
  end

  # A late scan is scored with the answers the check stored, so it cannot
  # quietly downgrade a phishing verdict that other vendors established.
  test "does not downgrade a phishing verdict the stored answers support" do
    @domain.record_check!(
      verdict: "phishing",
      confidence: 0.95,
      details: { service_results: [
        { service: "walshy", verdict: "phishing", confidence: 0.95 },
        { service: "virustotal", verdict: "phishing", confidence: 0.9 }
      ] }
    )

    scoring { collect(CollectableService.new(scan_result("clean", 0.6))) }

    assert_equal "phishing", @domain.reload.verdict.classification
  end

  test "keeps a known verdict when the scan learned nothing" do
    @domain.record_check!(
      verdict: "clean",
      confidence: 0.8,
      details: { service_results: [ { service: "walshy", verdict: "clean", confidence: 0.8 } ] }
    )

    scoring { collect(CollectableService.new(scan_result("unknown", 0.0))) }

    assert_equal "clean", @domain.reload.verdict.classification
  end

  test "leaves a verdict from a trusted source alone and does not come back" do
    @domain.record_trusted_verdict!(classification: "clean", confidence: 1.0, source: "trusted-feed")
    service = CollectableService.new(scan_result("phishing", 0.9))

    assert_no_enqueued_jobs { collect(service) }

    assert_empty service.calls
    assert_equal "clean", @domain.reload.verdict.classification
  end

  # ===========================================
  # A late answer that changes nothing
  # ===========================================

  def store(*answers, checked_at: 3.months.ago)
    @domain.record_check!(
      verdict: answers.first[1], confidence: answers.first[2],
      details: { service_results: answers.map { |service, verdict, confidence| { service: service, verdict: verdict, confidence: confidence } } }
    )
    @domain.update_column(:last_checked_at, checked_at)
    @domain.reload
  end

  def webhook_calls
    calls = 0
    WebhookService.stub(:notify_domain_verdict, ->(*) { calls += 1 }) { yield }
    calls
  end

  test "a late unknown leaves an old phishing verdict as it was" do
    store([ "fish_fish", "phishing", 0.95 ])
    checked_at = @domain.last_checked_at

    calls = webhook_calls { scoring { collect(CollectableService.new(scan_result("unknown", 0.0))) } }

    @domain.reload
    assert_equal "phishing", @domain.verdict.classification
    assert_equal checked_at, @domain.last_checked_at
    assert_equal 0, calls
  end

  test "a late answer the record already has changes nothing" do
    store([ "cloudflare_radar", "phishing", 0.9 ])
    checked_at = @domain.last_checked_at

    calls = webhook_calls { scoring { collect(CollectableService.new(scan_result("phishing", 0.9))) } }

    assert_equal checked_at, @domain.reload.last_checked_at
    assert_equal 0, calls
  end

  test "a late phishing answer on a phishing record does not notify again" do
    store([ "walshy", "phishing", 0.9 ])

    calls = webhook_calls { scoring { collect(CollectableService.new(scan_result("phishing", 0.8))) } }

    assert_equal "phishing", @domain.reload.verdict.classification
    assert_equal 0, calls
  end

  test "a late phishing answer that makes the record phishing notifies once" do
    store([ "walshy", "clean", 0.4 ])

    calls = webhook_calls { scoring { collect(CollectableService.new(scan_result("phishing", 0.9))) } }

    assert_equal "phishing", @domain.reload.verdict.classification
    assert_equal 1, calls
  end

  # Without the late scan this record is phishing on Fish Fish alone, with a
  # weak clean from VirusTotal. A scanner that saw nothing tips the vote to
  # clean, and a late scan may not do that.
  test "a late clean does not turn a phishing verdict clean" do
    store([ "fish_fish", "phishing", 0.95 ], [ "virustotal", "clean", 0.5 ])

    scoring { collect(CollectableService.new(scan_result("clean", 0.6))) }

    assert_equal "phishing", @domain.reload.verdict.classification
  end

  # ===========================================
  # Vendor failures
  # ===========================================

  def enqueued_collect
    enqueued_jobs.select { |job| job["job_class"] == "PhishScanCollectJob" }
  end

  test "a vendor error reschedules the next attempt" do
    collect(CollectableService.new(Phish::BaseService::ServiceError.new("boom")))

    assert_equal 1, enqueued_collect.size
    assert_equal 2, enqueued_collect.first["arguments"].first["attempt"]
  end

  test "a timeout reschedules the next attempt" do
    collect(CollectableService.new(Phish::BaseService::TimeoutError.new("slow")))

    assert_equal 1, enqueued_collect.size
  end

  test "a rate limit reschedules after the vendor's retry_after" do
    freeze_time do
      collect(CollectableService.new(Phish::BaseService::RateLimitError.new("slow down", retry_after: 600)))

      assert_equal 1, enqueued_collect.size
      assert_in_delta 600.seconds.from_now.to_f, Time.iso8601(enqueued_collect.first["scheduled_at"]).to_f, 1
    end
  end

  test "a vendor error on the last attempt gives up" do
    assert_no_enqueued_jobs do
      collect(CollectableService.new(Phish::BaseService::ServiceError.new("boom")), attempt: PhishScanCollectJob::MAX_ATTEMPTS)
    end
  end

  test "a missing key is discarded, not rescheduled" do
    assert_no_enqueued_jobs do
      collect(CollectableService.new(Phish::BaseService::AuthenticationError.new("no key")))
    end
  end

  # A scanner's lesser finding does not lower a detection either.
  test "a late clean does not lower a weak phishing verdict" do
    store([ "walshy", "phishing", 0.55 ])

    scoring { collect(CollectableService.new(scan_result("clean", 0.6))) }

    assert_equal "phishing", @domain.reload.verdict.classification
  end

  test "a late suspicious does not lower a phishing verdict" do
    store([ "walshy", "phishing", 0.55 ])

    scoring { collect(CollectableService.new(scan_result("suspicious", 0.75))) }

    assert_equal "phishing", @domain.reload.verdict.classification
  end

  # ===========================================
  # How late a scan may be
  # ===========================================

  test "a rate limit that would push the collection past an hour gives up" do
    assert_no_enqueued_jobs do
      collect(CollectableService.new(Phish::BaseService::RateLimitError.new("slow down", retry_after: 2.hours.to_i)))
    end
  end

  test "a scan that is still not ready an hour after the check gives up" do
    assert_no_enqueued_jobs do
      collect(CollectableService.new(nil), checked_at: 58.minutes.ago)
    end
  end

  test "the next attempt keeps the time of the original check" do
    checked_at = 10.minutes.ago.change(usec: 0)

    collect(CollectableService.new(nil), checked_at: checked_at)

    job = enqueued_collect.first
    assert_equal checked_at, ActiveJob::Arguments.deserialize(job["arguments"]).first[:checked_at]
  end
end
