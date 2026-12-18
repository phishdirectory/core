# frozen_string_literal: true

require "test_helper"

class Phish::RdapRecordTest < ActiveSupport::TestCase
  DOCUMENT = {
    "entities" => [
      { "roles" => [ "registrar" ], "handle" => "R-1",
        "publicIds" => [ { "type" => "IANA Registrar ID", "identifier" => "292" } ],
        "vcardArray" => [ "vcard", [ [ "version", {}, "text", "4.0" ], [ "fn", {}, "text", "Example Registrar" ] ] ] },
      { "roles" => [ "technical" ], "vcardArray" => [ "vcard", [ [ "email", {}, "text", "tech@example.test" ] ] ] },
      { "roles" => [ "abuse" ],
        "vcardArray" => [ "vcard", [ [ "email", {}, "text", "abuse@example.test" ], [ "tel", {}, "uri", "tel:+1.5555550100" ] ] ] }
    ],
    "events" => [
      { "eventAction" => "registration", "eventDate" => "2020-01-02T03:04:05Z" },
      { "eventAction" => "expiration", "eventDate" => "2030-01-02T03:04:05Z" }
    ],
    "nameservers" => [ { "ldhName" => "ns1.example.test" }, { "objectClassName" => "nameserver" } ],
    "status" => [ "client transfer prohibited" ],
    "secureDNS" => { "delegationSigned" => true }
  }.freeze

  test "the registration is read from the RDAP document" do
    record = Phish::RdapRecord.new(DOCUMENT)

    assert_equal "Example Registrar", record.registrar_name
    assert_equal "292", record.registrar_iana_id
    assert_equal "abuse@example.test", record.abuse_email
    assert_equal "tel:+1.5555550100", record.abuse_phone
    assert_equal Time.utc(2020, 1, 2, 3, 4, 5), record.registered_at
    assert_equal Time.utc(2030, 1, 2, 3, 4, 5), record.expires_at
    assert_equal [ "ns1.example.test" ], record.nameservers
    assert_equal [ "client transfer prohibited" ], record.status
    assert record.dnssec?
  end

  test "a registrar without a contact card is named by its handle" do
    record = Phish::RdapRecord.new({ "entities" => [ { "roles" => [ "registrar" ], "handle" => "R-1" } ] })

    assert_equal "R-1", record.registrar_name
    assert_nil record.abuse_email
  end

  test "fetch asks the registry the IANA bootstrap names for the TLD" do
    stub_request(:get, "https://rdap.verisign.com/com/v1/domain/example.com")
      .with(headers: { "User-Agent" => PhishDirectory::USER_AGENT })
      .to_return(status: 200, body: DOCUMENT.to_json)

    assert_equal "Example Registrar", Phish::RdapRecord.fetch("example.com").registrar_name
  end

  test "a domain the registry does not know is nil" do
    stub_request(:get, "https://rdap.verisign.com/com/v1/domain/example.com").to_return(status: 404, body: "")

    assert_nil Phish::RdapRecord.fetch("example.com")
  end

  test "a registry that cannot be reached is unavailable, not missing" do
    stub_request(:get, "https://rdap.verisign.com/com/v1/domain/example.com").to_timeout

    assert_raises(Phish::RdapRecord::Unavailable) { Phish::RdapRecord.fetch("example.com") }
  end

  test "a registry error is unavailable, not missing" do
    stub_request(:get, "https://rdap.verisign.com/com/v1/domain/example.com").to_return(status: 503)

    assert_raises(Phish::RdapRecord::Unavailable) { Phish::RdapRecord.fetch("example.com") }
  end
end
