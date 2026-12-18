# frozen_string_literal: true

require "test_helper"

class Phish::CloudflareRankingServiceTest < ActiveSupport::TestCase
  class TestableCloudflareRankingService < Phish::CloudflareRankingService
    private

    def credentials
      { api_token: "test_token" }
    end
  end

  setup do
    @service = TestableCloudflareRankingService.new
  end

  test "service_name returns cloudflare_ranking for the real service" do
    assert_equal "cloudflare_ranking", Phish::CloudflareRankingService.new.service_name
  end

  test "lookup returns the top tier for a highly ranked domain" do
    stub_ranking("google.com", rank: 1, bucket: "top 1000")

    signal = @service.lookup("google.com")

    assert signal[:ranked]
    assert_equal 1, signal[:rank]
    assert_equal "top", signal[:tier]
  end

  test "lookup falls back to the bucket when there is no exact rank" do
    stub_ranking("example.com", rank: nil, bucket: "top 200 thousand")

    signal = @service.lookup("example.com")

    assert signal[:ranked]
    assert_nil signal[:rank]
    assert_equal "top 200 thousand", signal[:bucket]
    assert_equal "moderate", signal[:tier]
  end

  test "lookup reads a bucket written in millions" do
    stub_ranking("example.com", rank: nil, bucket: "top 5 million")

    assert_equal "low", @service.lookup("example.com")[:tier]
  end

  test "lookup reads a bucket written as a plain number" do
    stub_ranking("example.com", rank: nil, bucket: "top 50,000")

    assert_equal "high", @service.lookup("example.com")[:tier]
  end

  # The live API returns the bucket as a bare number, for example "200" for
  # cloudflare.com, not the "top 200" wording the docs suggest.
  test "lookup reads the bare bucket format the live API returns" do
    stub_ranking("cloudflare.com", rank: 3, bucket: "200")

    signal = @service.lookup("cloudflare.com")

    assert signal[:ranked]
    assert_equal 3, signal[:rank]
    assert_equal "200", signal[:bucket]
    assert_equal "top", signal[:tier]
  end

  test "lookup falls back to a bare bucket when there is no rank" do
    stub_ranking("example.com", rank: nil, bucket: "200")

    assert_equal "top", @service.lookup("example.com")[:tier]
  end

  test "lookup returns category names" do
    stub_ranking(
      "example.com",
      rank: 500,
      bucket: "top 1000",
      categories: [
        { "id" => 81, "name" => "Content Servers", "superCategoryId" => 26 },
        { "id" => 155, "name" => "Technology" }
      ]
    )

    assert_equal [ "Content Servers", "Technology" ], @service.lookup("example.com")[:categories]
  end

  test "lookup treats a 404 as unranked rather than an error" do
    stub_request(:get, %r{radar/ranking/domain/never-ranked\.com})
      .to_return(status: 404, body: "{}", headers: { "Content-Type" => "application/json" })

    signal = @service.lookup("never-ranked.com")

    refute signal[:ranked]
    assert_nil signal[:tier]
    assert_empty signal[:categories]
  end

  test "lookup treats an empty result as unranked" do
    stub_request(:get, %r{radar/ranking/domain/quiet\.com})
      .to_return(
        status: 200,
        body: { result: {}, success: true }.to_json,
        headers: { "Content-Type" => "application/json" }
      )

    refute @service.lookup("quiet.com")[:ranked]
  end

  test "lookup normalizes the domain before querying" do
    stub_ranking("example.com", rank: 10, bucket: "top 1000")

    signal = @service.lookup("https://EXAMPLE.COM/some/path?a=1")

    assert_equal "example.com", signal[:domain]
    assert_equal "top", signal[:tier]
  end

  test "lookup returns nil for a blank domain" do
    assert_nil @service.lookup("")
  end

  test "lookup caches the signal" do
    original_cache = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new

    stub_ranking("cached.com", rank: 7, bucket: "top 1000")

    assert_equal "top", @service.lookup("cached.com")[:tier]
    assert_equal "top", @service.lookup("cached.com")[:tier]

    assert_requested :get, %r{radar/ranking/domain/cached\.com}, times: 1
  ensure
    Rails.cache = original_cache
  end

  test "lookup raises AuthenticationError when the token is missing" do
    assert_raises(Phish::BaseService::AuthenticationError) do
      Phish::CloudflareRankingService.new.lookup("example.com")
    end
  end

  test "lookup sends the bearer token" do
    stub_ranking("example.com", rank: 1, bucket: "top 1000")

    @service.lookup("example.com")

    assert_requested :get, %r{radar/ranking/domain/example\.com},
                     headers: { "Authorization" => "Bearer test_token" }
  end

  private

  def stub_ranking(domain, rank:, bucket:, categories: [])
    body = {
      result: {
        details_0: {
          categories: categories,
          bucket: bucket,
          rank: rank
        }
      },
      success: true
    }

    stub_request(:get, %r{radar/ranking/domain/#{Regexp.escape(domain)}})
      .to_return(
        status: 200,
        body: body.to_json,
        headers: { "Content-Type" => "application/json" }
      )
  end
end
