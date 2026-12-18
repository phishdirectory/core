# frozen_string_literal: true

require "test_helper"

class Phish::CheckphishServiceTest < ActiveSupport::TestCase
  # Credentials are not set in test, so a subclass supplies a key.
  class TestableCheckphishService < Phish::CheckphishService
    private

    def credentials
      { api_key: "test_api_key" }
    end
  end

  SCAN_URL = "https://developers.bolster.ai/api/neo/scan"
  STATUS_URL = "https://developers.bolster.ai/api/neo/scan/status"

  setup do
    @service = TestableCheckphishService.new
  end

  test "service_name returns checkphish for the real service" do
    assert_equal "checkphish", Phish::CheckphishService.new.service_name
  end

  test "check_url submits the url and reads the finished scan" do
    stub_scan(disposition: "phish", brand: "paypal")

    result = @service.check_url("https://evil.example/login")

    assert_equal "phishing", result[:verdict]
    assert_equal 0.95, result[:confidence]
    assert_equal "phish", result[:details][:disposition]
    assert_equal "paypal", result[:details][:brand]
    assert_equal "job_123", result[:details][:job_id]
    assert_requested :post, SCAN_URL, times: 1
  end

  test "check_url reports every malicious disposition as phishing" do
    %w[phish likely_phish scam cryptojacking].each do |disposition|
      stub_scan(disposition: disposition)

      result = @service.check_url("https://evil.example")

      assert_equal "phishing", result[:verdict], disposition
    end
  end

  test "check_url gives likely_phish a lower confidence than phish" do
    stub_scan(disposition: "likely_phish")

    assert_equal 0.8, @service.check_url("https://evil.example")[:confidence]
  end

  test "check_url reports risky but not phishing dispositions as suspicious" do
    %w[suspicious hacked_website drug_spam gambling streaming].each do |disposition|
      stub_scan(disposition: disposition)

      result = @service.check_url("https://odd.example")

      assert_equal "suspicious", result[:verdict], disposition
      assert_equal 0.7, result[:confidence]
    end
  end

  test "check_url reports clean as clean" do
    stub_scan(disposition: "clean")

    result = @service.check_url("https://good.example")

    assert_equal "clean", result[:verdict]
    assert_equal 0.85, result[:confidence]
  end

  test "check_url reports an unrecognized disposition as unknown, not as a risk" do
    [ "adult", "mortgage", nil ].each do |disposition|
      stub_scan(disposition: disposition)

      result = @service.check_url("https://other.example")

      assert_equal "unknown", result[:verdict], disposition.inspect
      assert_equal 0.0, result[:confidence]
    end
  end

  test "check_url is pending when the scan does not finish" do
    stub_request(:post, SCAN_URL).to_return(json({ jobID: "job_123" }))
    stub_request(:post, STATUS_URL).to_return(json({ job_id: "job_123", status: "PENDING" }))
    @service.stub(:sleep, nil) do
      result = @service.check_url("https://slow.example")

      assert_equal "pending", result[:verdict]
      assert_equal "job_123", result[:details][:job_id]
    end
  end

  test "check_domain scans the https url of the domain" do
    stub_scan(disposition: "clean")

    @service.check_domain("Example.COM")

    assert_requested(:post, SCAN_URL) { |request| JSON.parse(request.body).dig("urlInfo", "url") == "https://example.com" }
  end

  private

  def stub_scan(disposition:, brand: nil)
    stub_request(:post, SCAN_URL).to_return(json({ jobID: "job_123" }))
    stub_request(:post, STATUS_URL).to_return(json({
      job_id: "job_123",
      status: "DONE",
      url: "https://evil.example",
      disposition: disposition,
      brand: brand
    }))
  end

  def json(body)
    { status: 200, body: body.to_json, headers: { "Content-Type" => "application/json" } }
  end
end
