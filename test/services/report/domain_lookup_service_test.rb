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

  FakeSweep = Struct.new(:records) do
    def sweep(_domain) = records
  end

  def with_sweep(records = {}, &block)
    Report::DnsSweepService.stub(:new, ->(**) { FakeSweep.new(records) }, &block)
  end

  test "a tenant of a hosting platform is matched to the platform, never its registrar" do
    vercel = create_test_abuse_contact(name: "Vercel", hostname_patterns: [ "vercel.app" ])
    asked = []
    rdap = ->(domain) { asked << domain; nil }

    lookup = with_sweep({ "A" => [ "76.76.21.21" ] }) do
      Phish::RdapRecord.stub(:fetch, rdap) do
        @service.stub(:lookup_whois, nil) { @service.lookup("1nstagram.vercel.app") }
      end
    end

    assert_equal [ "1nstagram.vercel.app" ], asked
    assert_equal vercel, lookup.matched_hosting_contact
    assert_nil lookup.matched_registrar_contact
    assert_equal [ vercel ], lookup.matched_contacts
  end

  test "a resold name under a private suffix is looked up as itself" do
    asked = []
    rdap = ->(domain) { asked << domain; nil }

    with_sweep do
      Phish::RdapRecord.stub(:fetch, rdap) do
        @service.stub(:lookup_whois, nil) { @service.lookup("login.paypal-verify.us.com") }
      end
    end

    assert_equal [ "paypal-verify.us.com" ], asked
  end

  test "a subdomain is looked up in the registry under its registered domain" do
    asked = []
    rdap = ->(domain) { asked << domain; nil }

    with_sweep do
      Phish::RdapRecord.stub(:fetch, rdap) do
        @service.stub(:lookup_whois, nil) { @service.lookup("login.bank.example.co.uk") }
      end
    end

    assert_equal [ "example.co.uk" ], asked
  end

  test "the zone is still swept when the registry has nothing" do
    lookup = with_sweep({ "A" => [ "192.0.2.10" ] }) do
      Phish::RdapRecord.stub(:fetch, nil) do
        @service.stub(:lookup_whois, nil) { @service.lookup("bad.example") }
      end
    end

    assert_equal [ "192.0.2.10" ], lookup.a_records
    assert_not lookup.fresh?, "a lookup without registry data must be asked again next time"
  end

  test "a registry that does not answer leaves the earlier registration in place" do
    domain = "known-#{SecureRandom.hex(3)}.example"
    Report::DomainLookup.create!(domain: domain, registrar_name: "Example Registrar", lookup_source: "rdap",
                                 nameservers: [ "ns1.example.net" ], expires_at: 1.minute.ago)

    lookup = with_sweep({ "A" => [ "192.0.2.20" ] }) do
      Phish::RdapRecord.stub(:fetch, nil) do
        @service.stub(:lookup_whois, nil) { @service.lookup(domain) }
      end
    end

    assert_equal "Example Registrar", lookup.reload.registrar_name
    assert_equal [ "ns1.example.net" ], lookup.nameservers
    assert_equal [ "192.0.2.20" ], lookup.a_records
  end

  test "a lookup saved by another job at the same time is updated, not lost" do
    domain = "raced-#{SecureRandom.hex(3)}.example"
    winner = nil
    # The other job commits after this one looked for the row.
    find = ->(**) { winner ||= Report::DomainLookup.create!(domain: domain); Report::DomainLookup.new(domain: domain) }

    lookup = with_sweep({ "A" => [ "192.0.2.30" ] }) do
      Phish::RdapRecord.stub(:fetch, nil) do
        @service.stub(:lookup_whois, nil) do
          Report::DomainLookup.stub(:find_or_initialize_by, find) { @service.lookup(domain) }
        end
      end
    end

    assert_equal winner.id, lookup.id
    assert_equal [ "192.0.2.30" ], lookup.reload.a_records
  end
end
