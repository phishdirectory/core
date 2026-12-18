# frozen_string_literal: true

require "test_helper"

class Domain::AvailabilityServiceTest < ActiveSupport::TestCase
  FakeResolver = Struct.new(:addresses) do
    def getaddresses(_name) = addresses
  end

  def with_dns(*addresses, &block)
    Resolv::DNS.stub(:new, FakeResolver.new(addresses.map { |address| Resolv::IPv4.create(address) }), &block)
  end

  test "a domain that resolves and answers is available" do
    stub_request(:head, "https://up.example.test/")
      .with(headers: { "User-Agent" => PhishDirectory::USER_AGENT })
      .to_return(status: 200)

    result = with_dns("192.0.2.10") { Domain::AvailabilityService.check("HTTPS://UP.example.test/path?query=1") }

    assert_equal "up.example.test", result[:domain]
    assert_equal [ "192.0.2.10" ], result[:dns][:addresses]
    assert_equal({ reachable: true, status: 200, error: nil }, result[:http])
    assert result[:available]
    assert_kind_of Time, result[:checked_at]
  end

  test "a redirect counts as an answer" do
    stub_request(:head, "https://moved.example.test/").to_return(status: 301, headers: { "Location" => "https://elsewhere.example.test/" })

    result = with_dns("192.0.2.11") { Domain::AvailabilityService.check("moved.example.test") }

    assert_equal 301, result[:http][:status]
    assert result[:available]
  end

  test "plain HTTP is tried when HTTPS fails" do
    stub_request(:head, "https://plain.example.test/").to_raise(Faraday::ConnectionFailed.new("refused"))
    stub_request(:head, "http://plain.example.test/").to_return(status: 200)

    result = with_dns("192.0.2.12") { Domain::AvailabilityService.check("plain.example.test") }

    assert result[:available]
  end

  test "a domain that does not resolve is not asked over HTTP" do
    result = with_dns { Domain::AvailabilityService.check("gone.example.test") }

    assert_not result[:dns][:resolvable]
    assert_empty result[:dns][:addresses]
    assert_equal({ reachable: false, status: nil, error: "DNS not resolvable" }, result[:http])
    assert_not result[:available]
  end

  NETLIFY_NO_SITE = { status: 404, headers: { "Content-Type" => "text/plain; charset=utf-8", "Server" => "Netlify" } }.freeze

  test "netlify's own 404 for a name with no site means the site is gone" do
    stub_request(:head, "https://taken-down.netlify.app/").to_return(NETLIFY_NO_SITE)

    result = with_dns("192.0.2.13") { Domain::AvailabilityService.check("taken-down.netlify.app") }

    assert result[:dns][:resolvable]
    assert_equal({ reachable: false, status: 404, error: "No site at this name on netlify.app" }, result[:http])
    assert_not result[:available]
  end

  test "a live netlify site with no page at the root is up" do
    stub_request(:head, "https://login-only.netlify.app/")
      .to_return(status: 404, headers: { "Content-Type" => "text/html; charset=utf-8", "Server" => "Netlify" })

    result = with_dns("192.0.2.16") { Domain::AvailabilityService.check("login-only.netlify.app") }

    assert result[:available]
  end

  test "a site deeper under a shared host is matched too" do
    stub_request(:head, "https://preview.taken-down.netlify.app/").to_return(NETLIFY_NO_SITE)

    result = with_dns("192.0.2.17") { Domain::AvailabilityService.check("preview.taken-down.netlify.app") }

    assert_not result[:available]
  end

  test "a vercel deployment the platform disabled is gone" do
    stub_request(:head, "https://suspended.vercel.app/")
      .to_return(status: 402, headers: { "X-Vercel-Error" => "DEPLOYMENT_DISABLED" })

    result = with_dns("192.0.2.18") { Domain::AvailabilityService.check("suspended.vercel.app") }

    assert_equal({ reachable: false, status: 402, error: "No site at this name on vercel.app" }, result[:http])
  end

  test "a vercel deployment that is not found is gone" do
    stub_request(:head, "https://deleted.vercel.app/")
      .to_return(status: 404, headers: { "X-Vercel-Error" => "DEPLOYMENT_NOT_FOUND" })

    result = with_dns("192.0.2.19") { Domain::AvailabilityService.check("deleted.vercel.app") }

    assert_not result[:available]
  end

  test "a live vercel deployment with no page at the root is up" do
    stub_request(:head, "https://login-only.vercel.app/").to_return(status: 404, headers: { "Server" => "Vercel" })

    result = with_dns("192.0.2.20") { Domain::AvailabilityService.check("login-only.vercel.app") }

    assert result[:available]
  end

  test "a 404 on an ordinary domain still counts as an answer" do
    stub_request(:head, "https://kit-in-a-folder.example.test/").to_return(NETLIFY_NO_SITE)

    result = with_dns("192.0.2.14") { Domain::AvailabilityService.check("kit-in-a-folder.example.test") }

    assert result[:available]
  end

  test "the shared host itself is not a site under it" do
    stub_request(:head, "https://netlify.app/").to_return(NETLIFY_NO_SITE)

    result = with_dns("192.0.2.15") { Domain::AvailabilityService.check("netlify.app") }

    assert result[:available]
  end
end
