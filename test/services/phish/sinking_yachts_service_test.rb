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

  test "the feed sync still runs after domain checks used up the daily quota" do
    stub_request(:get, %r{\Ahttps://phish\.sinking\.yachts/v2/check/}).to_return(status: 404)
    stub_request(:get, "https://phish.sinking.yachts/v2/recent/660")
      .to_return(status: 200, body: [].to_json, headers: { "Content-Type" => "application/json" })

    Rails.cache.write("rate_limit:sinking_yachts:default:daily", 1000, expires_in: 1.day)
    assert_raises(Phish::BaseService::RateLimitError) { @service.check_domain("example.com") }

    result = @service.sync_recent(seconds: 660)

    assert result[:success]
  end
end
