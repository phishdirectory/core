# frozen_string_literal: true

require "test_helper"

class PhishCheckJobTest < ActiveJob::TestCase
  # Stands in for the aggregator so the job can run without network access.
  class FakeAggregator
    def initialize(result)
      @result = result
    end

    def check(_model, _value)
      @result
    end
  end

  setup do
    @url = Phish::Url.create!(url: "https://bad-#{SecureRandom.hex(4)}.example.com/login")
  end

  def with_aggregator_returning(result, &block)
    Phish::AggregatorService.stub(:new, FakeAggregator.new(result), &block)
  end

  test "writes the verdict using the columns that exist on verdicts" do
    result = {
      verdict: "phishing",
      confidence: 0.93,
      details: { service_results: [ { service: "walshy", verdict: "phishing" } ] }
    }

    with_aggregator_returning(result) do
      PhishCheckJob.perform_now("url", @url.id)
    end

    @url.reload
    assert_not_nil @url.verdict
    assert_equal "phishing", @url.verdict.classification
    assert_in_delta 0.93, @url.verdict.confidence_score, 0.001
    assert_equal 1, @url.verdict.sources.size
    assert @url.last_checked_at.present?
  end

  test "a clean result is recorded without raising" do
    result = { verdict: "clean", confidence: 0.88, details: { service_results: [] } }

    with_aggregator_returning(result) do
      PhishCheckJob.perform_now("url", @url.id)
    end

    assert_equal "clean", @url.reload.verdict.classification
  end

  test "an unknown result does not erase an established verdict" do
    with_aggregator_returning({ verdict: "phishing", confidence: 0.95, details: {} }) do
      PhishCheckJob.perform_now("url", @url.id)
    end

    with_aggregator_returning({ verdict: "unknown", confidence: 0.0, details: { all_services_failed: true } }) do
      PhishCheckJob.perform_now("url", @url.id)
    end

    assert_equal "phishing", @url.reload.verdict.classification
  end

  test "a missing record is discarded rather than retried forever" do
    assert_nothing_raised do
      perform_enqueued_jobs do
        PhishCheckJob.perform_later("url", SecureRandom.uuid)
      end
    end
  end

  test "an email is checked and keeps what its vendors found" do
    email = Phish::Email.create!(email: "job-#{SecureRandom.hex(4)}@example.com")
    result = { verdict: "suspicious", confidence: 0.6, details: { attributes: { disposable: true } } }

    with_aggregator_returning(result) do
      PhishCheckJob.perform_now("email", email.id)
    end

    email.reload
    assert_equal "suspicious", email.verdict.classification
    assert email.disposable
  end

  test "a job queued under the old class name still checks its record" do
    with_aggregator_returning({ verdict: "clean", confidence: 0.9, details: {} }) do
      PhishUrlCheckJob.perform_now(@url.id)
    end

    assert_equal "clean", @url.reload.verdict.classification
  end
end
