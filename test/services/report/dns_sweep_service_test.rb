# frozen_string_literal: true

require "test_helper"

# A phishing site on platform hosting resolves to a shared anycast address that
# belongs to a CDN, not to the platform serving the page. The CNAME and the
# reverse lookup are what name the party who can take it down, so the sweep has
# to surface them for the matcher and for a human reading the case.
class Report::DnsSweepServiceTest < ActiveSupport::TestCase
  def records
    {
      "A" => [ "76.76.21.21" ],
      "AAAA" => [ "2606:4700::1" ],
      "CNAME" => [ "cname.vercel-dns.com." ],
      "NS" => [ "ns1.vercel-dns.com." ],
      "MX" => [ { "preference" => 10, "exchange" => "mx.example.com." } ],
      "PTR" => { "76.76.21.21" => "cname.vercel-dns.com." }
    }
  end

  test "the serving hostnames are the ones that name who runs the page" do
    serving = Report::DnsSweepService.serving_hostnames(records)

    assert_equal [ "cname.vercel-dns.com" ], serving
    assert_not_includes serving, "ns1.vercel-dns.com", "a nameserver is not a serving host"
    assert_not_includes serving, "mx.example.com", "a mail host is not a serving host"
  end

  test "nameservers are kept apart as the weaker signal" do
    assert_equal [ "ns1.vercel-dns.com" ], Report::DnsSweepService.nameserver_hostnames(records)
  end

  test "hostnames are deduplicated across case and trailing dots" do
    duplicated = { "CNAME" => [ "a.example.com." ], "PTR" => { "192.0.2.1" => "A.EXAMPLE.COM" } }

    assert_equal [ "a.example.com" ], Report::DnsSweepService.serving_hostnames(duplicated)
  end

  test "an empty sweep yields no hostnames" do
    assert_empty Report::DnsSweepService.serving_hostnames({})
    assert_empty Report::DnsSweepService.nameserver_hostnames({})
  end

  test "a blank domain is not queried" do
    assert_empty Report::DnsSweepService.new.sweep("")
    assert_empty Report::DnsSweepService.new.sweep(nil)
  end

  test "the record types swept are the ones that name a party to report to" do
    types = Report::DnsSweepService::RECORD_TYPES.keys

    assert_equal %w[A AAAA CNAME NS MX TXT SOA CAA], types
  end

  test "a domain that does not resolve yields no records rather than raising" do
    result = nil

    assert_nothing_raised do
      result = Report::DnsSweepService.new.sweep("does-not-exist-#{SecureRandom.hex(8)}.invalid")
    end
    assert_empty result
  end

  test "a resolver timeout degrades to no records and is logged" do
    log = StringIO.new

    result = Resolv::DNS.stub(:open, ->(*) { raise Resolv::ResolvTimeout }) do
      Report::DnsSweepService.new(logger: Logger.new(log)).sweep("example.com")
    end

    assert_empty result
    assert_match(/WARN.*DNS sweep failed for example.com/, log.string)
  end

  test "a bug in the sweep is not hidden as a DNS failure" do
    Resolv::DNS.stub(:open, ->(*) { raise NoMethodError, "bug" }) do
      assert_raises(NoMethodError) { Report::DnsSweepService.new.sweep("example.com") }
    end
  end
end
