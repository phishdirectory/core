# frozen_string_literal: true

require "test_helper"
require "benchmark"

class Phish::AggregatorServiceTest < ActiveSupport::TestCase
  # Stands in for a detection service. The aggregator only ever calls
  # #service_name, #check_domain and #check_url on its collaborators.
  class FakeService
    attr_reader :service_name

    def initialize(name, result: nil, error: nil)
      @service_name = name
      @result = result
      @error = error
    end

    def check_domain(_value)
      raise @error if @error

      @result
    end
    alias_method :check_url, :check_domain
  end

  def verdict_from(name, verdict, confidence)
    FakeService.new(
      name,
      result: { service: name, verdict: verdict, confidence: confidence, details: {} }
    )
  end

  def failing(name, error)
    FakeService.new(name, error: error)
  end

  # The scoring config is pinned, so these assertions describe the algorithm
  # rather than whatever per-service weights the credentials carry.
  SCORING = { min_confidence: 0.3, default_weight: 1.0, weights: {} }.freeze

  def aggregator(*fakes)
    Phish::AggregatorService.new(services: fakes, scoring: Phish::Scoring.new(SCORING))
  end

  # ===========================================
  # Scoring
  # ===========================================

  test "an authoritative source overrides the weighted vote when uncontested" do
    result = aggregator(
      verdict_from("fish_fish", "phishing", 0.99),
      verdict_from("virustotal", "suspicious", 0.6),
      verdict_from("walshy", "phishing", 0.4)
    ).check(Phish::Domain, "bad.com")

    assert_equal "phishing", result[:verdict]
    assert_equal "fish_fish", result[:details][:authoritative_source]
    assert_equal "Authoritative source detection", result[:details][:reason]
  end

  test "an authoritative source below the confidence bar does not override" do
    result = aggregator(
      verdict_from("sinking_yachts", "phishing", 0.5),
      verdict_from("virustotal", "clean", 0.95),
      verdict_from("walshy", "clean", 0.95)
    ).check(Phish::Domain, "good.com")

    assert_equal "clean", result[:verdict]
    assert_nil result[:details][:authoritative_source]
  end

  test "agreeing services produce a phishing verdict" do
    result = aggregator(
      verdict_from("virustotal", "phishing", 0.9),
      verdict_from("walshy", "phishing", 0.8)
    ).check(Phish::Domain, "bad.com")

    assert_equal "phishing", result[:verdict]
    assert result[:confidence] >= 0.3
  end

  test "agreeing services produce a clean verdict" do
    result = aggregator(
      verdict_from("virustotal", "clean", 0.9),
      verdict_from("walshy", "clean", 0.8)
    ).check(Phish::Domain, "good.com")

    assert_equal "clean", result[:verdict]
  end

  test "disagreeing services produce a suspicious verdict" do
    result = aggregator(
      verdict_from("virustotal", "phishing", 0.8),
      verdict_from("walshy", "clean", 0.8)
    ).check(Phish::Domain, "unclear.com")

    assert_equal "suspicious", result[:verdict]
  end

  test "results below the confidence threshold do not decide the verdict" do
    result = aggregator(
      verdict_from("virustotal", "clean", 0.1),
      verdict_from("walshy", "clean", 0.2)
    ).check(Phish::Domain, "noisy.com")

    assert_equal "unknown", result[:verdict]
    assert_match(/confidence threshold/, result[:details][:reason])
  end

  test "a weak phishing answer that nothing outweighs makes the record suspicious" do
    result = aggregator(
      verdict_from("virustotal", "phishing", 0.1),
      verdict_from("walshy", "clean", 0.1)
    ).check(Phish::Domain, "noisy.com")

    assert_equal "suspicious", result[:verdict]
    assert_equal 0.1, result[:confidence]
  end

  test "a confident clean answer outweighs a weak phishing answer" do
    result = aggregator(
      verdict_from("virustotal", "phishing", 0.2),
      verdict_from("walshy", "clean", 0.9)
    ).check(Phish::Domain, "fine.com")

    assert_equal "clean", result[:verdict]
  end

  test "a suspicious answer gives the suspicious verdict its confidence" do
    result = aggregator(
      verdict_from("virustotal", "suspicious", 0.6),
      verdict_from("walshy", "clean", 0.2)
    ).check(Phish::Domain, "odd.com")

    assert_equal "suspicious", result[:verdict]
    assert_equal 0.6, result[:confidence]
  end

  # ===========================================
  # Failure isolation
  #
  # Response parsing runs outside BaseService#with_error_handling, so a vendor
  # returning unexpected JSON raises NoMethodError rather than ServiceError.
  # That must not cancel the other services.
  # ===========================================

  test "a service raising an unexpected error does not stop the others" do
    result = aggregator(
      failing("virustotal", NoMethodError.new("undefined method 'dig' for nil")),
      verdict_from("walshy", "phishing", 0.9),
      verdict_from("google_safe_browsing", "phishing", 0.9)
    ).check(Phish::Domain, "bad.com")

    assert_equal "phishing", result[:verdict],
                 "the two healthy services should still decide the verdict"
    assert_equal 2, result[:details][:services_checked]
    assert_equal 1, result[:details][:failed_services].size
    assert_equal "virustotal", result[:details][:failed_services].first[:service]
    assert_equal "NoMethodError", result[:details][:failed_services].first[:error]
  end

  test "a service raising a ServiceError does not stop the others" do
    result = aggregator(
      failing("virustotal", Phish::BaseService::ServiceError.new("upstream 502")),
      verdict_from("walshy", "clean", 0.9)
    ).check(Phish::Domain, "good.com")

    assert_equal "clean", result[:verdict]
    assert_equal 1, result[:details][:failed_services].size
  end

  test "every service failing reports unknown and flags the total failure" do
    result = aggregator(
      failing("virustotal", Phish::BaseService::ServiceError.new("upstream 502")),
      failing("walshy", NoMethodError.new("boom"))
    ).check(Phish::Domain, "nobody-knows.com")

    assert_equal "unknown", result[:verdict]
    assert result[:details][:all_services_failed],
           "callers must be able to tell an outage from a genuine no-data result"
    assert_match(/2 service\(s\) failed/, result[:details][:reason])
  end

  test "no services at all reports unknown without flagging a failure" do
    result = aggregator.check(Phish::Domain, "nothing.com")

    assert_equal "unknown", result[:verdict]
    assert_nil result[:details][:all_services_failed]
    assert_equal "No services returned results", result[:details][:reason]
  end

  test "a rate limited service is recorded rather than treated as a failure" do
    result = aggregator(
      failing("virustotal", Phish::BaseService::RateLimitError.new("slow down", retry_after: 30)),
      verdict_from("walshy", "clean", 0.9)
    ).check(Phish::Domain, "good.com")

    assert_equal "clean", result[:verdict]
    assert_nil result[:details][:failed_services]
    assert_equal "virustotal", result[:details][:rate_limited_services].first[:service]
    assert_equal 30, result[:details][:rate_limited_services].first[:retry_after]
  end

  # ===========================================
  # Protection
  # ===========================================

  test "a protected domain short circuits before any service runs" do
    domain = "protected-#{SecureRandom.hex(4)}.com"
    Phish::Protection.create!(
      protectable_type: "Phish::Domain",
      protectable_value: domain,
      protected_by: create_test_user
    )

    result = aggregator(
      failing("virustotal", NoMethodError.new("should never be called"))
    ).check(Phish::Domain, domain)

    assert_equal "protected", result[:verdict]
    assert_equal 1.0, result[:confidence]
  end

  # ===========================================
  # URL path
  # ===========================================

  test "check_url isolates failures the same way check_domain does" do
    result = aggregator(
      failing("virustotal", NoMethodError.new("boom")),
      verdict_from("walshy", "phishing", 0.9),
      verdict_from("google_safe_browsing", "phishing", 0.85)
    ).check(Phish::Url, "https://bad.com/login")

    assert_equal "phishing", result[:verdict]
    assert_equal 1, result[:details][:failed_services].size
  end

  # ===========================================
  # Concurrency
  # ===========================================

  # Stands in for a slow vendor.
  class SlowService < FakeService
    def initialize(name, delay:, **kwargs)
      super(name, **kwargs)
      @delay = delay
    end

    def check_domain(value)
      sleep @delay
      super
    end
    alias_method :check_url, :check_domain
  end

  test "services are called concurrently, not one after another" do
    slow = 3.times.map do |i|
      SlowService.new(
        "slow#{i}",
        delay: 0.3,
        result: { service: "slow#{i}", verdict: "clean", confidence: 0.9, details: {} }
      )
    end

    elapsed = Benchmark.realtime { aggregator(*slow).check(Phish::Domain, "slow.com") }

    assert_operator elapsed, :<, 0.75,
                    "three 0.3s services should overlap, not sum to 0.9s"
  end

  test "every concurrent result is still collected" do
    slow = 3.times.map do |i|
      SlowService.new(
        "slow#{i}",
        delay: 0.05,
        result: { service: "slow#{i}", verdict: "phishing", confidence: 0.9, details: {} }
      )
    end

    result = aggregator(*slow).check(Phish::Domain, "slow.com")

    assert_equal "phishing", result[:verdict]
    assert_equal 3, result[:details][:services_checked]
  end

  test "a failure in one concurrent call does not lose the others" do
    result = aggregator(
      SlowService.new("slow", delay: 0.05,
                      result: { service: "slow", verdict: "clean", confidence: 0.9, details: {} }),
      failing("boom", NoMethodError.new("bang"))
    ).check(Phish::Domain, "mixed.com")

    assert_equal "clean", result[:verdict]
    assert_equal 1, result[:details][:failed_services].size
  end

  # ===========================================
  # Authoritative sources need corroboration
  # ===========================================

  test "a lone authoritative hit that others contradict does not decide alone" do
    result = aggregator(
      verdict_from("fish_fish", "phishing", 0.99),
      verdict_from("virustotal", "clean", 0.95),
      verdict_from("google_safe_browsing", "clean", 0.95),
      verdict_from("walshy", "clean", 0.95)
    ).check(Phish::Domain, "contested.com")

    assert_nil result[:details][:authoritative_source],
               "one stale list entry should not override every other source"
    assert_equal "clean", result[:verdict]
  end

  test "two authoritative sources agreeing still decide immediately" do
    result = aggregator(
      verdict_from("fish_fish", "phishing", 0.99),
      verdict_from("sinking_yachts", "phishing", 0.95),
      verdict_from("virustotal", "clean", 0.95)
    ).check(Phish::Domain, "corroborated.com")

    assert_equal "phishing", result[:verdict]
    assert_equal "fish_fish", result[:details][:authoritative_source]
  end

  test "a lone authoritative hit nobody contradicts still decides" do
    result = aggregator(
      verdict_from("fish_fish", "phishing", 0.99),
      verdict_from("virustotal", "suspicious", 0.5)
    ).check(Phish::Domain, "uncontested.com")

    assert_equal "phishing", result[:verdict]
    assert_equal "fish_fish", result[:details][:authoritative_source]
  end

  test "a weak clean signal does not count as contradiction" do
    result = aggregator(
      verdict_from("fish_fish", "phishing", 0.99),
      verdict_from("virustotal", "clean", 0.1)
    ).check(Phish::Domain, "weak.com")

    assert_equal "phishing", result[:verdict]
  end

  # ===========================================
  # Kinds
  # ===========================================

  class FakeEmailService
    def service_name = "ipqualityscore"

    def check_email(_value)
      { service: "ipqualityscore", verdict: "phishing", confidence: 0.9, details: { disposable: true, fraud_score: 90 } }
    end
  end

  test "an email is scored by the same algorithm and keeps the attributes its vendors found" do
    result = aggregator(FakeEmailService.new).check(Phish::Email, " Bad@Example.COM ")

    assert_equal "phishing", result[:verdict]
    assert_equal "bad@example.com", result[:details][:email]
    assert_equal true, result[:details][:attributes][:disposable]
  end

  class FakeSingleVendor
    def initialize(verdict, confidence)
      @answer = { service: "ipqualityscore", verdict: verdict, confidence: confidence, details: {} }
    end

    def service_name = "ipqualityscore"
    def check_email(_value) = @answer
    def check_phone(_value) = @answer
  end

  # Emails and phone numbers have one vendor, so its weak warnings are all
  # there is to go on.
  [ [ Phish::Email, "someone@example.com" ], [ Phish::PhoneNumber, "+15555550123" ] ].each do |model, value|
    test "a lone weak #{model.kind} warning is suspicious at the vendor's confidence" do
      { [ "suspicious", 0.0 ] => 0.0, [ "phishing", 0.2 ] => 0.2, [ "suspicious", 0.5 ] => 0.5 }.each do |(verdict, confidence), expected|
        result = aggregator(FakeSingleVendor.new(verdict, confidence)).check(model, value)

        assert_equal "suspicious", result[:verdict], "#{verdict} at #{confidence}"
        assert_equal expected, result[:confidence], "#{verdict} at #{confidence}"
      end
    end

    test "a lone confident #{model.kind} answer decides" do
      assert_equal "phishing", aggregator(FakeSingleVendor.new("phishing", 0.8)).check(model, value)[:verdict]
      assert_equal "clean", aggregator(FakeSingleVendor.new("clean", 0.9)).check(model, value)[:verdict]
    end
  end

  test "a vendor that does not understand a kind is not asked about it" do
    result = aggregator(FakeEmailService.new).check(Phish::Domain, "example.com")

    assert_equal "No services returned results", result[:details][:reason]
    assert_nil result[:details][:failed_services]
  end

  test "each kind has its own default vendors" do
    assert_includes Phish::AggregatorService::DEFAULT_SERVICES.fetch("url"), :virustotal
    assert_equal %i[ipqualityscore], Phish::AggregatorService::DEFAULT_SERVICES.fetch("phone_number")
  end

  # ===========================================
  # Recheck
  # ===========================================

  test "a recheck scores the new answer together with the stored ones" do
    service = verdict_from("virustotal", "phishing", 0.9)
    previous = [
      { service: "walshy", verdict: "phishing", confidence: 0.8 },
      { service: "virustotal", verdict: "clean", confidence: 0.9 }
    ]

    result = Phish::AggregatorService.new(scoring: Phish::Scoring.new(SCORING)).then do |agg|
      Phish::ServiceFactory.stub(:build, service) do
        agg.recheck(Phish::Domain, "bad.com", "virustotal", previous_results: previous)
      end
    end

    assert_equal "phishing", result[:verdict]
    assert_equal %w[walshy virustotal], result[:details][:service_results].map { |r| r[:service] }
    assert_equal "virustotal", result[:details][:retried_service]
  end

  # ===========================================
  # Pending scans
  # ===========================================

  def pending_scan(name, scan_id)
    FakeService.new(
      name,
      result: { service: name, verdict: "unknown", confidence: 0.0, details: { status: "pending", scan_id: scan_id } }
    )
  end

  # A scan that cannot finish inside the check is only reachable through its
  # id, so the outcome has to carry it to the record.
  test "a pending scan is listed on the outcome" do
    result = aggregator(pending_scan("cloudflare_radar", "scan-xyz"), verdict_from("walshy", "clean", 0.8))
               .check(Phish::Domain, "pending.com")

    assert_equal [ { service: "cloudflare_radar", scan_id: "scan-xyz" } ], result[:details][:pending_scans]
  end

  test "a pending answer without a scan id is not listed" do
    result = aggregator(pending_scan("cloudflare_radar", nil)).check(Phish::Domain, "pending.com")

    assert_nil result[:details][:pending_scans]
  end

  test "an answer that is not pending is not listed" do
    result = aggregator(verdict_from("walshy", "clean", 0.8)).check(Phish::Domain, "answered.com")

    assert_nil result[:details][:pending_scans]
  end

  test "a recheck with a scan id reads the scan instead of asking again" do
    service = FakeService.new("cloudflare_radar")
    calls = []
    service.define_singleton_method(:collect) do |scan_id:, kind:, key:|
      calls << [ scan_id, kind, key ]
      { service: "cloudflare_radar", verdict: "phishing", confidence: 0.9, details: {} }
    end
    service.define_singleton_method(:check_domain) { |_value| flunk "the vendor was asked again" }

    result = Phish::ServiceFactory.stub(:build, service) do
      aggregator.recheck(Phish::Domain, "Later.com", "cloudflare_radar", previous_results: [], scan_id: "scan-abc")
    end

    assert_equal [ [ "scan-abc", "domain", "later.com" ] ], calls
    assert_equal "phishing", result[:verdict]
    assert_equal "cloudflare_radar", result[:details][:retried_service]
  end

  test "a recheck with nothing new to say changes nothing" do
    service = FakeService.new("virustotal", result: nil)

    result = Phish::ServiceFactory.stub(:build, service) do
      Phish::AggregatorService.new.recheck(Phish::Domain, "quiet.com", "virustotal", previous_results: [])
    end

    assert_nil result
  end

  test "a vendor that does not answer in time counts as failed" do
    hung = FakeService.new("walshy")
    hung.define_singleton_method(:check_domain) { |_value| sleep 5 }
    original = Phish::AggregatorService::OVERALL_TIMEOUT
    silence_warnings { Phish::AggregatorService.const_set(:OVERALL_TIMEOUT, 0.2) }

    result = aggregator(hung).check(Phish::Domain, "hung.com")

    assert result[:details][:all_services_failed]
    assert_equal "Timeout", result[:details][:failed_services].first[:error]
  ensure
    silence_warnings { Phish::AggregatorService.const_set(:OVERALL_TIMEOUT, original) }
  end
end
