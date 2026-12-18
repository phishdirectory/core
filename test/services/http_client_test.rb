# frozen_string_literal: true

require "test_helper"

class HttpClientTest < ActiveSupport::TestCase
  test "Retry-After in seconds is read as is" do
    assert_equal 120, HttpClient.retry_after_seconds({ "retry-after" => "120" })
  end

  test "Retry-After as an HTTP date is the time left until then" do
    travel_to Time.utc(2026, 1, 1, 12, 0, 0) do
      assert_equal 90, HttpClient.retry_after_seconds({ "Retry-After" => "Thu, 01 Jan 2026 12:01:30 GMT" })
    end
  end

  test "a missing or unreadable Retry-After waits the default" do
    assert_equal HttpClient::DEFAULT_RETRY_AFTER, HttpClient.retry_after_seconds(nil)
    assert_equal HttpClient::DEFAULT_RETRY_AFTER, HttpClient.retry_after_seconds({ "retry-after" => "soon" })
  end

  test "a retry waits at least the floor and the default when the vendor named no time" do
    assert_equal HttpClient::MIN_RETRY_AFTER.seconds, HttpClient.retry_wait(1)
    assert_equal HttpClient::DEFAULT_RETRY_AFTER.seconds, HttpClient.retry_wait(nil)
    assert_equal 300.seconds, HttpClient.retry_wait(300)
  end

  test "a JSON body with a charset is parsed" do
    stub_request(:get, "https://api.example.test/thing")
      .to_return(status: 200, body: { ok: true }.to_json, headers: { "Content-Type" => "application/json; charset=utf-8" })

    assert_equal({ "ok" => true }, HttpClient.connection(base_url: "https://api.example.test").get("thing").body)
  end

  test "a site connection hands back an error page and its raw bytes" do
    stub_request(:get, "https://site.example.test/missing")
      .with(headers: { "User-Agent" => PhishDirectory::USER_AGENT })
      .to_return(status: 404, body: '{"not":"parsed"}', headers: { "Content-Type" => "application/json" })

    response = HttpClient.site_connection(timeout: 5, open_timeout: 5).get("https://site.example.test/missing")

    assert_equal 404, response.status
    assert_equal '{"not":"parsed"}', response.body
  end
end
