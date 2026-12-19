# frozen_string_literal: true

require "test_helper"

class Phish::UrlTest < ActiveSupport::TestCase
  class FakeAggregator
    attr_reader :values

    def initialize
      @values = []
    end

    def check(_model, value)
      @values << value
      { verdict: "phishing", confidence: 0.9, details: { service_results: [] } }
    end
  end

  def short_url
    Phish::Url.create!(url: "https://bit.ly/#{SecureRandom.hex(4)}")
  end

  test "a shortened link is checked at its destination" do
    url = short_url
    stub_request(:get, url.url).to_return(status: 301, headers: { "Location" => "https://evil.test/login" })
    aggregator = FakeAggregator.new

    url.check!(aggregator: aggregator)

    assert_equal [ "https://evil.test/login" ], aggregator.values
    assert_equal "https://evil.test/login", url.reload.expanded_url
    assert_equal "evil.test", url.destination_domain
  end

  test "a shortened link that will not expand is checked as it is" do
    url = short_url
    stub_request(:get, url.url).to_return(status: 404)
    aggregator = FakeAggregator.new

    url.check!(aggregator: aggregator)

    assert_equal [ url.url ], aggregator.values
    assert_nil url.reload.expanded_url
  end

  test "a link that is not shortened is never expanded" do
    url = Phish::Url.create!(url: "https://plain-#{SecureRandom.hex(4)}.test/login")
    aggregator = FakeAggregator.new

    url.check!(aggregator: aggregator)

    assert_equal [ url.url ], aggregator.values
    assert_not_requested :get, url.url
  end

  test "the api says whether a link was shortened and where it leads" do
    url = short_url
    url.update!(expanded_url: "https://evil.test/login")

    json = url.as_api_json

    assert_equal true, json[:was_shortened]
    assert_equal "https://evil.test/login", json[:expanded_url]
    assert_not Phish::Url.new(url: "https://example.com/").shortened?
  end

  test "without_secrets drops user info, the query and the fragment" do
    assert_equal "https://example.com/login",
                 Phish::Url.without_secrets("https://admin:hunter2@example.com/login?token=x#me@example.org")
    assert_equal "https://example.com/a@b", Phish::Url.without_secrets("https://example.com/a@b")
    assert_equal "https://example.com/", Phish::Url.without_secrets("https://example.com/")
  end
end
