# frozen_string_literal: true

require "test_helper"

class Phish::SinkingYachtsServiceTest < ActiveSupport::TestCase
  setup do
    @original_cache = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new
    @service = Phish::SinkingYachtsService.new
  end

  teardown do
    Rails.cache = @original_cache
  end

  test "the feed sync still runs when domain checks used up their quota" do
    stub_request(:get, %r{\Ahttps://phish\.sinking\.yachts/v2/check/}).to_return(status: 404)
    stub_request(:get, "https://phish.sinking.yachts/v2/recent/660")
      .to_return(status: 200, body: [].to_json, headers: { "Content-Type" => "application/json" })

    Rails.cache.write("rate_limit:sinking_yachts:default:minute", 30, expires_in: 1.minute)
    assert_raises(Phish::BaseService::RateLimitError) { @service.check_domain("example.com") }

    assert @service.sync_recent(seconds: 660)[:success]
  end

  test "domain checks have no daily cap" do
    stub_request(:get, %r{\Ahttps://phish\.sinking\.yachts/v2/check/}).to_return(status: 404)

    Rails.cache.write("rate_limit:sinking_yachts:default:daily", 5_000, expires_in: 1.day)

    assert_nil @service.check_domain("example.com")
  end
end
