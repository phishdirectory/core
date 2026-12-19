# frozen_string_literal: true

require "test_helper"

class Phish::EvidenceLinkTest < ActiveSupport::TestCase
  test "a urlscan scan id is an exact link" do
    link = Phish::EvidenceLink.for(service: "urlscan", details: { uuid: "abc-123" }, domain: "evil.com")

    assert_equal({ reference: "abc-123", url: "https://urlscan.io/result/abc-123/", link_kind: "exact" }, link)
  end

  test "a link the vendor returned wins over one built from its scan id" do
    link = Phish::EvidenceLink.for(
      service: "urlscan", details: { "uuid" => "abc-123", "result_url" => "https://urlscan.io/result/other/" }, domain: "evil.com"
    )

    assert_equal "https://urlscan.io/result/other/", link[:url]
    assert_equal "exact", link[:link_kind]
  end

  test "a returned link that is not http is ignored" do
    link = Phish::EvidenceLink.for(service: "urlscan", details: { result_url: "javascript:alert(1)" }, domain: "evil.com")

    assert_equal "https://urlscan.io/search/#evil.com", link[:url]
    assert_equal "lookup", link[:link_kind]
  end

  test "a returned link on another host is not trusted as the scan" do
    link = Phish::EvidenceLink.for(
      service: "urlscan", details: { uuid: "abc-123", result_url: "https://evil.example/urlscan.io/result/x" }, domain: "evil.com"
    )
    assert_equal "https://urlscan.io/result/abc-123/", link[:url]

    other = Phish::EvidenceLink.for(service: "checkphish", details: { permalink: "https://evil.example/x" }, domain: "evil.com")
    assert_nil other
  end

  test "a returned link on the vendor's own host, or a subdomain of it, is the scan" do
    link = Phish::EvidenceLink.for(service: "urldna", details: { result_url: "https://app.urldna.io/scan/9" }, domain: "evil.com")

    assert_equal({ url: "https://app.urldna.io/scan/9", link_kind: "exact" }, link)
  end

  test "without a scan id a vendor with a public page gets a lookup link" do
    link = Phish::EvidenceLink.for(service: "virustotal", details: {}, domain: "evil.com")

    assert_equal({ url: "https://www.virustotal.com/gui/domain/evil.com", link_kind: "lookup" }, link)
  end

  test "the domain is escaped" do
    link = Phish::EvidenceLink.for(service: "virustotal", domain: "a b.com")

    assert_equal "https://www.virustotal.com/gui/domain/a+b.com", link[:url]
  end

  test "the domain comes from the url when only a url was checked" do
    link = Phish::EvidenceLink.for(service: "virustotal", url: "https://evil.com/login")

    assert_equal "https://www.virustotal.com/gui/domain/evil.com", link[:url]
  end

  test "Google Safe Browsing looks up the full url when there is one" do
    link = Phish::EvidenceLink.for(service: "google_safe_browsing", domain: "evil.com", url: "https://evil.com/login")

    assert_equal "https://transparencyreport.google.com/safe-browsing/search?url=#{CGI.escape("https://evil.com/login")}", link[:url]
  end

  test "a scan id without a link keeps the reference" do
    assert_equal({ reference: "scan-9" }, Phish::EvidenceLink.for(service: "urldna", details: { scan_id: "scan-9" }, domain: "evil.com"))
  end

  test "nothing to link to is nil" do
    assert_nil Phish::EvidenceLink.for(service: "checkphish", details: {}, domain: "evil.com")
    assert_nil Phish::EvidenceLink.for(service: "virustotal", details: nil)
    assert_nil Phish::EvidenceLink.for(service: "virustotal", url: "http://[not a url")
  end
end
