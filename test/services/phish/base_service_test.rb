# frozen_string_literal: true

require "test_helper"

class Phish::BaseServiceTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  class TestableVirustotalService < Phish::VirustotalService
    private

    def credentials = { api_key: "test_api_key" }
  end

  test "a vendor with no record of a URL is asked to analyse it" do
    stub_request(:get, %r{virustotal\.com/api/v3/urls/}).to_return(status: 404)
    submit = stub_request(:post, %r{virustotal\.com/api/v3/urls\z})
      .to_return(status: 200, body: { data: { id: "analysis-1" } }.to_json, headers: { "Content-Type" => "application/json" })

    result = TestableVirustotalService.new.check_url("https://unseen.example.com/")

    assert_requested submit
    assert_equal "pending", result[:verdict]
    assert_equal "analysis-1", result[:details][:analysis_id]
  end

  test "our own quota running out is reported as a rate limit" do
    service = Class.new(Phish::BaseService) do
      def self.name = "Phish::QuotaTestService"
      rate_limit :minute, requests: 0, period: 1.minute
      def call = with_rate_limit { :called }
    end.new

    assert_raises(Phish::BaseService::RateLimitError) { service.call }
  end

  test "a feed queues a check for a domain we have not judged" do
    service = Phish::OpenphishService.new
    domain = "feed-#{SecureRandom.hex(4)}.example.com"

    assert_enqueued_with(job: PhishCheckJob) do
      assert service.send(:import_domain, "https://#{domain}/login")
    end
    assert Phish::Domain.exists?(domain: domain)
  end

  test "a feed leaves a domain we already judged alone" do
    domain = Phish::Domain.create!(domain: "judged-#{SecureRandom.hex(4)}.example.com")
    domain.record_check!(verdict: "phishing", confidence: 0.9, details: {})

    assert_no_enqueued_jobs(only: PhishCheckJob) do
      assert_not Phish::OpenphishService.new.send(:import_domain, domain.domain)
    end
  end

  test "a feed entry that is not a domain is skipped" do
    assert_not Phish::OpenphishService.new.send(:import_domain, "not a domain")
  end

  class TestableIpqualityscoreService < Phish::IpqualityscoreService
    private

    def credentials = { api_key: "test_api_key" }
  end

  test "a refused IPQualityScore request is a failure, not an unknown answer" do
    stub_request(:get, %r{ipqualityscore\.com/api/json/email/})
      .to_return(status: 200, body: { success: false, message: "Insufficient credits" }.to_json,
                 headers: { "Content-Type" => "application/json" })

    assert_raises(Phish::BaseService::ServiceError) do
      TestableIpqualityscoreService.new.check_email("someone@example.com")
    end
  end

  test "a bug next to a request is raised as itself, not as a vendor failure" do
    service = Class.new(Phish::BaseService) do
      def self.name = "Phish::BugTestService"
      def call = with_error_handling { nil.fetch(:x) }
    end.new

    assert_raises(NoMethodError) { service.call }
  end

  test "a connection failure is a vendor failure" do
    stub_request(:get, "https://vendor.example.test/x").to_raise(Faraday::ConnectionFailed.new("refused"))
    service = Class.new(Phish::BaseService) do
      def self.name = "Phish::ConnTestService"
      def call = get(connection(base_url: "https://vendor.example.test"), "x")
    end.new

    assert_raises(Phish::BaseService::ServiceError) { service.call }
  end
end
