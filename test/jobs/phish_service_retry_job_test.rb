# frozen_string_literal: true

require "test_helper"

class PhishServiceRetryJobTest < ActiveJob::TestCase
  # Stands in for a vendor that was rate limited during the check.
  class RetriedService
    def initialize(answer)
      @answer = answer
    end

    def service_name = "virustotal"

    def check_domain(_value) = @answer
  end

  setup do
    @domain = Phish::Domain.create!(domain: "retried.com")
  end

  def answer(verdict, confidence, details: {})
    { service: "virustotal", verdict: verdict, confidence: confidence, details: details }
  end

  def store(*answers)
    @domain.record_check!(
      verdict: answers.first[1], confidence: answers.first[2],
      details: { service_results: answers.map { |service, verdict, confidence| { service: service, verdict: verdict, confidence: confidence } } }
    )
    @domain.update_column(:last_checked_at, 3.months.ago)
    @domain.reload
  end

  def retry_with(answer)
    calls = 0
    WebhookService.stub(:notify_domain_verdict, ->(*) { calls += 1 }) do
      Phish::Scoring.stub(:new, Phish::Scoring.new({ min_confidence: 0.3, default_weight: 1.0, weights: {} })) do
        Phish::ServiceFactory.stub(:build, RetriedService.new(answer)) do
          PhishServiceRetryJob.perform_now(record_type: "domain", record_id: @domain.id, service_name: "virustotal")
        end
      end
    end
    calls
  end

  test "a retry that re-derives a stored phishing answer changes nothing" do
    store([ "walshy", "phishing", 0.9 ], [ "virustotal", "phishing", 0.8 ])
    checked_at = @domain.last_checked_at

    assert_equal 0, retry_with(answer("phishing", 0.8))

    assert_equal checked_at, @domain.reload.last_checked_at
  end

  test "a retry that adds to a phishing verdict does not notify again" do
    store([ "walshy", "phishing", 0.9 ])

    assert_equal 0, retry_with(answer("phishing", 0.7))

    assert_equal "phishing", @domain.reload.verdict.classification
  end

  test "a retry that makes the record phishing notifies once" do
    store([ "walshy", "clean", 0.4 ])

    assert_equal 1, retry_with(answer("phishing", 0.95))
  end

  test "a retry that learned nothing writes nothing" do
    store([ "walshy", "phishing", 0.9 ])
    checked_at = @domain.last_checked_at

    retry_with(answer("unknown", 0.0))

    assert_equal checked_at, @domain.reload.last_checked_at
  end

  test "a pending scan from a retry is collected later, not written" do
    store([ "walshy", "clean", 0.8 ])
    checked_at = @domain.last_checked_at

    assert_enqueued_with(job: PhishScanCollectJob) do
      retry_with(answer("unknown", 0.0, details: { status: "pending", scan_id: "scan-retry" }))
    end

    assert_equal checked_at, @domain.reload.last_checked_at
  end
end
