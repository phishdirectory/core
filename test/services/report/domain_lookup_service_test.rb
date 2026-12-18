# frozen_string_literal: true

require "test_helper"

class Report::DomainLookupServiceTest < ActiveSupport::TestCase
  setup do
    @log = StringIO.new
    @service = Report::DomainLookupService.new(logger: Logger.new(@log))
  end

  test "a TLD with no WHOIS parser is a quiet miss, not a failure" do
    Whois.stub(:whois, ->(*) { raise Whois::ParserNotFound, "none" }) do
      assert_nil @service.send(:lookup_whois, "bad.example")
    end

    assert_includes @log.string, "No WHOIS parser available"
    assert_not_includes @log.string, "WHOIS lookup failed"
  end

  test "a WHOIS outage is logged as a failure" do
    Whois.stub(:whois, ->(*) { raise Whois::ConnectionError, "down" }) do
      assert_nil @service.send(:lookup_whois, "bad.example")
    end

    assert_includes @log.string, "WHOIS lookup failed: down"
  end

  test "an RDAP outage falls back to WHOIS quietly" do
    Phish::RdapRecord.stub(:fetch, ->(*) { raise Phish::RdapRecord::Unavailable, "registry down" }) do
      assert_nil @service.send(:lookup_rdap, "bad.example")
    end

    assert_includes @log.string, "RDAP lookup failed: registry down"
  end

  test "the RDAP result carries the abuse contact" do
    document = {
      "entities" => [
        { "roles" => [ "registrar" ], "vcardArray" => [ "vcard", [ [ "fn", {}, "text", "Example Registrar" ] ] ] },
        { "roles" => [ "abuse" ], "vcardArray" => [ "vcard", [ [ "email", {}, "text", "abuse@example.test" ] ] ] }
      ]
    }

    Phish::RdapRecord.stub(:fetch, Phish::RdapRecord.new(document)) do
      result = @service.send(:lookup_rdap, "example.com")

      assert_equal "rdap", result[:lookup_source]
      assert_equal "Example Registrar", result[:registrar_name]
      assert_equal "abuse@example.test", result[:registrar_abuse_email]
      assert_equal document, result[:raw_rdap]
    end
  end
end
