# frozen_string_literal: true

require "test_helper"

class ApplicationJobTest < ActiveJob::TestCase
  class RaisingJob < ApplicationJob
    def perform(error_class)
      raise error_class.constantize, "vendor failed"
    end
  end

  class CountingJob < ApplicationJob
    cattr_accessor :attempts, default: 0

    def perform
      self.class.attempts += 1
      raise Phish::BaseService::ServiceError, "vendor failed"
    end
  end

  test "a vendor timeout is retried" do
    assert_enqueued_with(job: RaisingJob) do
      RaisingJob.perform_now("Phish::BaseService::TimeoutError")
    end
  end

  test "a vendor server error is retried" do
    assert_enqueued_with(job: RaisingJob) do
      RaisingJob.perform_now("Phish::BaseService::ServiceError")
    end
  end

  test "a vendor error stops after three attempts" do
    CountingJob.attempts = 0

    # perform_enqueued_jobs wraps the error that escapes the last attempt.
    failure = assert_raises(Minitest::UnexpectedError) do
      perform_enqueued_jobs { CountingJob.perform_later }
    end
    assert_kind_of Phish::BaseService::ServiceError, failure.error
    assert_equal 3, CountingJob.attempts
  end

  %w[AuthenticationError NotFoundError RateLimitError].each do |name|
    test "a vendor #{name} fails at once" do
      assert_raises("Phish::BaseService::#{name}".constantize) do
        RaisingJob.perform_now("Phish::BaseService::#{name}")
      end
      assert_no_enqueued_jobs
    end
  end

  test "a job's own rules still win over these" do
    assert_enqueued_with(job: PhishServiceRetryJob) do
      PhishServiceRetryJob.new(record_type: "domain", record_id: "x", service_name: "virustotal")
                          .rescue_with_handler(Phish::BaseService::RateLimitError.new("limited"))
    end
  end
end
