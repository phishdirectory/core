# frozen_string_literal: true

require "test_helper"

class Oauth::MetadataDocumentClientTest < ActiveSupport::TestCase
  URL = "https://client.example/oauth/metadata.json"
  DOCUMENT = { "client_id" => URL, "client_name" => "Example",
               "redirect_uris" => [ "https://client.example/cb" ] }.freeze

  def fetch(target = URL, addresses: [ "93.184.215.14" ])
    Resolv.stub(:getaddresses, ->(host) { host == "client.example" ? addresses : [] }) do
      Oauth::MetadataDocumentClient.new.fetch(URI(target))
    end
  end

  def assert_fetch_error(pattern, **options)
    error = assert_raises(Oauth::MetadataDocumentClient::FetchError) { fetch(**options) }
    assert_match pattern, error.message
  end

  test "fetches the json document" do
    stub_request(:get, URL).to_return(status: 200, body: DOCUMENT.to_json)

    assert_equal DOCUMENT, fetch
  end

  test "refuses a url that is not https on port 443" do
    error = assert_raises(Oauth::MetadataDocumentClient::FetchError) { fetch("http://client.example/m.json") }
    assert_match(/https on port 443/, error.message)

    error = assert_raises(Oauth::MetadataDocumentClient::FetchError) { fetch("https://client.example:8443/m.json") }
    assert_match(/https on port 443/, error.message)
  end

  test "refuses a host that resolves to a private address" do
    assert_fetch_error(/not a public address/, addresses: [ "93.184.215.14", "10.0.0.5" ])
    assert_fetch_error(/not a public address/, addresses: [ "127.0.0.1" ])
    assert_fetch_error(/not a public address/, addresses: [ "169.254.169.254" ])
  end

  test "refuses a host that does not resolve" do
    assert_fetch_error(/does not resolve/, addresses: [])
  end

  test "refuses a redirect" do
    stub_request(:get, URL).to_return(status: 302, headers: { "Location" => "https://other.example/" })

    assert_fetch_error(/answered 302/)
  end

  test "refuses a body over the size limit" do
    stub_request(:get, URL).to_return(status: 200, body: "x" * (Oauth::MetadataDocumentClient::MAX_BYTES + 1))

    assert_fetch_error(/larger than/)
  end

  test "refuses a body that is not a json object" do
    stub_request(:get, URL).to_return(status: 200, body: "[1]")
    assert_fetch_error(/not a JSON object/)

    stub_request(:get, URL).to_return(status: 200, body: "{")
    assert_fetch_error(/not valid JSON/)
  end

  test "turns a timeout into a fetch error" do
    stub_request(:get, URL).to_timeout

    assert_fetch_error(/could not fetch/)
  end

  test "the whole fetch has one deadline" do
    slow_dns = ->(_host) { sleep(1) && [ "93.184.215.14" ] }

    error = Resolv.stub(:getaddresses, slow_dns) do
      assert_raises(Oauth::MetadataDocumentClient::FetchError) do
        Oauth::MetadataDocumentClient.new(timeout: 0.2).fetch(URI(URL))
      end
    end
    assert_match(/could not fetch/, error.message)
  end

  %w[127.0.0.1 10.1.2.3 172.16.0.1 192.168.1.1 169.254.169.254 100.64.0.1 0.0.0.0
     ::1 fc00::1 fd00::1 fe80::1 ::ffff:127.0.0.1 nonsense].each do |address|
    test "blocks #{address}" do
      assert Oauth::MetadataDocumentClient.blocked?(address)
    end
  end

  %w[93.184.215.14 2606:2800:21f:cb07:6820:80da:af6b:8b2c].each do |address|
    test "allows #{address}" do
      assert_not Oauth::MetadataDocumentClient.blocked?(address)
    end
  end
end
