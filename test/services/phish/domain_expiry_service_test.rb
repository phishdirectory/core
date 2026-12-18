# frozen_string_literal: true

require "test_helper"

class Phish::DomainExpiryServiceTest < ActiveSupport::TestCase
  setup do
    @service = Phish::DomainExpiryService.new
  end

  test "lookup returns cached result if fresh" do
    record = Phish::DomainRegistration.create!(
      domain: "example.com",
      registrar: "Test Registrar",
      registered_at: 1.year.ago,
      expires_at: 1.year.from_now,
      queried_at: 1.hour.ago
    )

    result = @service.lookup("example.com")

    assert_equal "example.com", result[:domain]
    assert_equal "Test Registrar", result[:registrar]
  end

  test "lookup normalizes domain" do
    record = Phish::DomainRegistration.create!(
      domain: "example.com",
      registrar: "Test Registrar",
      queried_at: 1.hour.ago
    )

    assert_equal "example.com", @service.lookup("https://example.com/path")[:domain]
    assert_equal "example.com", @service.lookup("EXAMPLE.COM")[:domain]
    assert_equal "example.com", @service.lookup("example.com:8080")[:domain]
  end

  test "lookup calculates domain_age_days correctly" do
    record = Phish::DomainRegistration.create!(
      domain: "example.com",
      registered_at: 100.days.ago,
      queried_at: 1.hour.ago
    )

    result = @service.lookup("example.com")

    assert_equal 100, result[:domain_age_days]
  end

  test "lookup calculates days_until_expiry correctly" do
    record = Phish::DomainRegistration.create!(
      domain: "example.com",
      expires_at: 100.days.from_now,
      queried_at: 1.hour.ago
    )

    result = @service.lookup("example.com")

    assert_in_delta 100, result[:days_until_expiry], 1
  end

  test "bulk_lookup returns results for multiple domains" do
    Phish::DomainRegistration.create!(
      domain: "example1.com",
      registrar: "Registrar 1",
      queried_at: 1.hour.ago
    )
    Phish::DomainRegistration.create!(
      domain: "example2.com",
      registrar: "Registrar 2",
      queried_at: 1.hour.ago
    )

    result = @service.bulk_lookup([ "example1.com", "example2.com" ])

    assert_equal 2, result[:results].size
    assert_equal "Registrar 1", result[:results]["example1.com"][:registrar]
    assert_equal "Registrar 2", result[:results]["example2.com"][:registrar]
  end

  test "an RDAP outage falls back to WHOIS" do
    whois_result = { source: "whois", registrar: "Whois Registrar" }

    Phish::RdapRecord.stub(:fetch, ->(*) { raise Phish::RdapRecord::Unavailable, "down" }) do
      @service.stub(:whois_lookup, whois_result) do
        assert_equal "whois", @service.lookup("fallback.example")[:source]
      end
    end
  end

  test "a lookup that could not reach any source is unavailable, not missing" do
    Phish::RdapRecord.stub(:fetch, ->(*) { raise Phish::RdapRecord::Unavailable, "down" }) do
      Whois::Client.stub(:new, -> { raise Whois::ConnectionError, "whois down" }) do
        assert_raises(Phish::DomainExpiryService::UnavailableError) { @service.lookup("outage.example") }
      end
    end
  end

  test "a domain no source knows is not found" do
    Phish::RdapRecord.stub(:fetch, nil) do
      Whois::Client.stub(:new, -> { raise Whois::ServerNotFound, "no server" }) do
        assert_raises(Phish::DomainExpiryService::DomainNotFoundError) { @service.lookup("unknown.example") }
      end
    end
  end

  test "a bug in the lookup is not reported as a missing domain" do
    Phish::RdapRecord.stub(:fetch, ->(*) { raise NoMethodError, "bug" }) do
      assert_raises(NoMethodError) { @service.lookup("bug.example") }
    end
  end

  LOOKUP_KEYS = %i[
    domain registrar registrar_url registered_at updated_at expires_at domain_age_days
    days_until_expiry nameservers status dnssec source queried_at
  ].freeze

  FakeRdap = Data.define(:registrar_name, :registrar_url, :registered_at, :updated_at, :expires_at,
                         :nameservers, :status) do
    def dnssec? = true
  end

  test "a fresh lookup and a stored one answer with the same keys and values" do
    rdap = FakeRdap.new(
      registrar_name: "RDAP Registrar", registrar_url: "https://registrar.example",
      registered_at: Time.zone.parse("2020-01-02T03:04:05Z"), updated_at: Time.zone.parse("2024-05-06T07:08:09Z"),
      expires_at: 30.days.from_now.change(usec: 0), nameservers: [ "ns1.example", "ns1.example", nil ],
      status: [ "active" ]
    )

    fresh = Phish::RdapRecord.stub(:fetch, rdap) { @service.lookup("keys.example") }
    Rails.cache.clear
    stored = @service.lookup("keys.example")

    assert_equal LOOKUP_KEYS, fresh.keys
    assert_equal fresh, stored
    assert_equal "2020-01-02T03:04:05Z", fresh[:registered_at]
    assert_equal "2024-05-06T07:08:09Z", fresh[:updated_at]
    assert_equal [ "ns1.example" ], fresh[:nameservers]
    assert_equal "rdap", fresh[:source]
    assert fresh[:dnssec]
  end

  test "service_name returns domain_expiry" do
    assert_equal "domain_expiry", @service.service_name
  end
end
