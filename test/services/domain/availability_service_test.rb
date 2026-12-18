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
end
