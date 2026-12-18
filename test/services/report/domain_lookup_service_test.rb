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

  test "the registrar and abuse contact are read from the RDAP contact cards" do
    response = {
      "entities" => [
        { "roles" => [ "registrar" ], "handle" => "R-1",
          "vcardArray" => [ "vcard", [ [ "version", {}, "text", "4.0" ], [ "fn", {}, "text", "Example Registrar" ] ] ] },
        { "roles" => [ "technical" ], "vcardArray" => [ "vcard", [ [ "email", {}, "text", "tech@example.test" ] ] ] },
        { "roles" => [ "abuse" ],
          "vcardArray" => [ "vcard", [ [ "email", {}, "text", "abuse@example.test" ], [ "tel", {}, "uri", "tel:+1.5555550100" ] ] ] }
      ]
    }

    result = @service.send(:parse_rdap_response, response)

    assert_equal "Example Registrar", result[:registrar_name]
    assert_equal "abuse@example.test", result[:registrar_abuse_email]
    assert_equal "tel:+1.5555550100", result[:registrar_abuse_phone]
  end

  test "a registrar without a contact card is named by its handle" do
    result = @service.send(:parse_rdap_response, { "entities" => [ { "roles" => [ "registrar" ], "handle" => "R-1" } ] })

    assert_equal "R-1", result[:registrar_name]
    assert_nil result[:registrar_abuse_email]
  end
end
