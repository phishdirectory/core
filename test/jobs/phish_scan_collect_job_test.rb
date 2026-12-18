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

  def collect(service, record_id: @domain.id, attempt: 1)
    Phish::ServiceFactory.stub(:build, service) do
      PhishScanCollectJob.perform_now(
        record_type: "domain", record_id: record_id,
        service_name: "cloudflare_radar", scan_id: "scan-abc", attempt: attempt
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

  # Regression: a record with no verdict yet is the normal case for a first
  # check, and "unknown" is the normal answer when Cloudflare holds no
  # verdicts. The late result must still save a valid verdict.
  test "gives a record that has no verdict a classification" do
    collect(CollectableService.new(scan_result("unknown", 0.0)))

    assert_equal "unknown", @domain.reload.verdict&.classification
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

  test "leaves a verdict from a trusted source alone" do
    @domain.record_trusted_verdict!(classification: "clean", confidence: 1.0, source: "trusted-feed")
    service = CollectableService.new(scan_result("phishing", 0.9))

    collect(service)

    assert_empty service.calls
    assert_equal "clean", @domain.reload.verdict.classification
  end
end
