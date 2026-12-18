# frozen_string_literal: true

require "test_helper"

class Phish::ApivoidServiceTest < ActiveSupport::TestCase
  DOMAIN_ENDPOINT = "https://api.apivoid.com/v2/domain-reputation"
  URL_ENDPOINT = "https://api.apivoid.com/v2/url-reputation"

  # Credentials are not set in test, so a subclass supplies a key.
  class TestableApivoidService < Phish::ApivoidService
    private

    def credentials
      { api_key: "test_api_key" }
    end
  end

  setup do
    @service = TestableApivoidService.new
  end

  test "service_name returns apivoid for the real service" do
    assert_equal "apivoid", Phish::ApivoidService.new.service_name
  end

  test "ServiceFactory builds the service" do
    assert_instance_of Phish::ApivoidService, Phish::ServiceFactory.build(:apivoid)
  end

  test "check_domain sends the api key and the normalized host" do
    stub_domain(risk: 0)

    @service.check_domain("https://EVIL.EXAMPLE/login?a=1")

    assert_requested(:post, DOMAIN_ENDPOINT) do |request|
      request.headers["X-Api-Key"] == "test_api_key" &&
        JSON.parse(request.body) == { "host" => "evil.example" }
    end
  end

  test "check_domain returns phishing for a high risk score" do
    stub_domain(risk: 100, detected: [ "Phishing Database", "OpenPhish" ])

    result = @service.check_domain("evil.example")

    assert_equal "phishing", result[:verdict]
    assert_equal 1.0, result[:confidence]
    assert_equal 100, result[:details][:risk_score]
    assert_equal 2, result[:details][:detections]
    assert_equal 42, result[:details][:engines_count]
    assert_equal [ "Phishing Database", "OpenPhish" ], result[:details][:detected_by]
    assert_equal "evil.example", result[:details][:domain]
    assert_equal "apivoid", result[:details][:source]
  end

  test "check_domain returns suspicious for a blocklist hit with a low risk score" do
    stub_domain(risk: 10, detected: [ "Spam List" ])

    result = @service.check_domain("listed.example")

    assert_equal "suspicious", result[:verdict]
    assert_equal Phish::ApivoidService::MIN_SUSPICIOUS_CONFIDENCE, result[:confidence]
  end

  test "check_domain returns suspicious for a middle risk score" do
    stub_domain(risk: 55)

    result = @service.check_domain("odd.example")

    assert_equal "suspicious", result[:verdict]
    assert_equal 0.55, result[:confidence]
  end

  test "check_domain returns suspicious at the suspicious boundary" do
    stub_domain(risk: 30)

    assert_equal "suspicious", @service.check_domain("odd.example")[:verdict]
  end

  test "check_domain returns phishing at the phishing boundary with a blocklist hit" do
    stub_domain(risk: 70, detected: [ "Phishing Database" ])

    assert_equal "phishing", @service.check_domain("evil.example")[:verdict]
  end

  test "check_domain keeps a high risk score with no blocklist hit at suspicious" do
    stub_domain(risk: 90)

    result = @service.check_domain("new-login-example.xyz")

    assert_equal "suspicious", result[:verdict]
    assert_equal 0.9, result[:confidence]
  end

  test "check_domain counts is_domain_blacklisted as a hit when detections is missing" do
    stub_request(:post, DOMAIN_ENDPOINT).to_return(json({
      host: "listed.example",
      security_checks: { is_domain_blacklisted: true },
      risk_score: { result: 15 }
    }))

    assert_equal "suspicious", @service.check_domain("listed.example")[:verdict]
  end

  test "check_domain returns a weak clean for a low risk score and no detections" do
    stub_domain(risk: 0)

    result = @service.check_domain("google.com")

    assert_equal "clean", result[:verdict]
    assert_equal Phish::ApivoidService::CLEAN_CONFIDENCE, result[:confidence]
    assert_equal [], result[:details][:detected_by]
  end

  test "check_domain returns unknown when the risk score is missing or not a number" do
    stub_request(:post, DOMAIN_ENDPOINT).to_return(json({ host: "x.example", risk_score: { result: "high" } }))

    result = @service.check_domain("x.example")

    assert_equal "unknown", result[:verdict]
    assert_equal 0.0, result[:confidence]
    assert_nil result[:details][:risk_score]
  end

  test "check_domain returns unknown for a body that is not an object" do
    stub_request(:post, DOMAIN_ENDPOINT).to_return(json([ 1, 2 ]))

    result = @service.check_domain("x.example")

    assert_equal "unknown", result[:verdict]
  end

  test "check_url sends the normalized url" do
    stub_url(risk: 0)

    @service.check_url("HTTPS://GOOD.EXAMPLE/Path")

    assert_requested(:post, URL_ENDPOINT) do |request|
      request.headers["X-Api-Key"] == "test_api_key" &&
        JSON.parse(request.body) == { "url" => "https://good.example/Path" }
    end
  end

  test "check_url returns phishing when the page matches the phishing rules" do
    stub_url(risk: 40, phishing_heuristic: true)

    result = @service.check_url("https://evil.example/login")

    assert_equal "phishing", result[:verdict]
    assert_equal Phish::ApivoidService::PHISHING_HEURISTIC_CONFIDENCE, result[:confidence]
    assert result[:details][:phishing_heuristic]
    assert_equal "https://evil.example/login", result[:details][:url]
  end

  test "check_url reads the domain blocklist of the url scan" do
    stub_url(risk: 75, detected: [ "Phishing Database" ])

    result = @service.check_url("https://evil.example/login")

    assert_equal "phishing", result[:verdict]
    assert_equal 0.75, result[:confidence]
    assert_equal [ "Phishing Database" ], result[:details][:detected_by]
  end

  test "results are cached to save credits" do
    with_memory_cache do
      stub_domain(risk: 90, detected: [ "Phishing Database" ])

      first = @service.check_domain("evil.example")
      second = @service.check_domain("evil.example")

      assert_equal first[:verdict], second[:verdict]
      assert_requested :post, DOMAIN_ENDPOINT, times: 1
    end
  end

  test "an unknown result is not cached" do
    with_memory_cache do
      stub_request(:post, DOMAIN_ENDPOINT).to_return(json({}))

      @service.check_domain("evil.example")
      @service.check_domain("evil.example")

      assert_requested :post, DOMAIN_ENDPOINT, times: 2
    end
  end

  test "raises ServiceError when APIVoid has a server error" do
    stub_request(:post, DOMAIN_ENDPOINT).to_return(json({ error: "Server error" }, status: 503))

    assert_raises(Phish::BaseService::ServiceError) do
      @service.check_domain("evil.example")
    end
  end

  test "raises AuthenticationError when no api key is configured" do
    assert_raises(Phish::BaseService::AuthenticationError) do
      Phish::ApivoidService.new.check_domain("evil.example")
    end
  end

  test "raises AuthenticationError when APIVoid rejects the key" do
    stub_request(:post, DOMAIN_ENDPOINT).to_return(json({ error: "API key is not valid" }, status: 401))

    assert_raises(Phish::BaseService::AuthenticationError) do
      @service.check_domain("evil.example")
    end
  end

  test "raises RateLimitError when APIVoid returns 429" do
    stub_request(:post, DOMAIN_ENDPOINT)
      .to_return(status: 429, headers: { "Retry-After" => "30" })

    error = assert_raises(Phish::BaseService::RateLimitError) do
      @service.check_domain("evil.example")
    end

    assert_equal 30, error.retry_after
  end

  private

  def stub_domain(risk:, detected: [])
    stub_request(:post, DOMAIN_ENDPOINT).to_return(json({
      host: "example.com",
      blacklists: blacklist(detected),
      security_checks: { is_domain_blacklisted: detected.any?, detections_count: detected.size },
      risk_score: { result: risk }
    }))
  end

  def stub_url(risk:, detected: [], phishing_heuristic: false)
    stub_request(:post, URL_ENDPOINT).to_return(json({
      url: "https://example.com/",
      domain_blacklist: blacklist(detected),
      security_checks: { is_phishing_heuristic: phishing_heuristic, is_domain_blacklisted: detected.any? },
      risk_score: { result: risk }
    }))
  end

  # APIVoid indexes engines as an object keyed "0", "1", ...
  def blacklist(detected)
    names = detected + [ "Clean Engine" ]
    engines = names.each_with_index.to_h do |name, index|
      [ index.to_s, { name: name, detected: detected.include?(name), reference: "https://example.org", confidence: "high", elapsed_ms: 0 } ]
    end

    { engines: engines, detections: detected.size, engines_count: 42, detection_rate: "0%", scan_time_ms: 10 }
  end

  def json(body, status: 200)
    { status: status, body: body.to_json, headers: { "Content-Type" => "application/json" } }
  end

  # The test environment uses a null store, so caching needs a real one.
  def with_memory_cache
    original = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new
    yield
  ensure
    Rails.cache = original
  end
end
