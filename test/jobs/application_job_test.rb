# frozen_string_literal: true

require "test_helper"

class ApplicationJobTest < ActiveJob::TestCase
  class RaisingJob < ApplicationJob
    def perform(error_class)
      raise error_class.constantize, "vendor failed"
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
    job = RaisingJob.new("Phish::BaseService::ServiceError")
    # retry_on counts attempts for each rule, keyed by its exception list.
    job.exception_executions = { "[Phish::BaseService::ServiceError]" => 2 }

    assert_raises(Phish::BaseService::ServiceError) { job.perform_now }
    assert_no_enqueued_jobs
  end

  test "a missing API key fails at once" do
    assert_raises(Phish::BaseService::AuthenticationError) do
      RaisingJob.perform_now("Phish::BaseService::AuthenticationError")
    end
    assert_no_enqueued_jobs
  end

  test "a vendor with no record fails at once" do
    assert_raises(Phish::BaseService::NotFoundError) do
      RaisingJob.perform_now("Phish::BaseService::NotFoundError")
    end
    assert_no_enqueued_jobs
  end
end
