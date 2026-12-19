# frozen_string_literal: true

require "test_helper"

# In production a request reaches Puma through Cloudflare, Traefik on alastor
# and Thruster (config/trusted_proxies.rb). Puma sees Thruster on loopback,
# and X-Forwarded-For holds the client, the Cloudflare edge and the Docker
# gateway. Before the proxies were trusted, remote_ip was the Cloudflare edge,
# and Rack::Attack put every client behind one edge in one bucket.
class ClientIpTest < ActionDispatch::IntegrationTest
  CLIENT = "203.0.113.7"
  OTHER_CLIENT = "198.51.100.23"
  CLOUDFLARE_EDGE = "172.68.10.20" # in 172.64.0.0/13
  DOCKER_GATEWAY = "172.18.0.1"

  setup do
    # See test/integration/rate_limiting_test.rb: fixed windows, and a null
    # store that cannot count.
    travel_to Time.zone.at((Time.now.to_i / 1.hour.to_i + 1) * 1.hour.to_i)
    @original_rails_cache = Rails.cache
    @original_attack_store = Rack::Attack.cache.store
    store = ActiveSupport::Cache::MemoryStore.new
    Rails.cache = store
    Rack::Attack.cache.store = store
  end

  teardown do
    Rails.cache = @original_rails_cache
    Rack::Attack.cache.store = @original_attack_store
  end

  # The headers Thruster passes to Puma for a request from +client+.
  def through_proxies(client, sent_by_client: nil)
    chain = [ sent_by_client, client, CLOUDFLARE_EDGE, DOCKER_GATEWAY ].compact
    { "X-Forwarded-For" => chain.join(", ") }
  end

  def throttle_key(name)
    Rack::Attack.throttles.fetch(name).block.call(Rack::Attack::Request.new(request.env))
  end

  test "remote_ip and the req/ip throttle key are the client behind Cloudflare" do
    get root_path, headers: through_proxies(CLIENT), env: { "REMOTE_ADDR" => "127.0.0.1" }

    assert_equal CLIENT, request.remote_ip
    assert_equal CLIENT, throttle_key("req/ip")
  end

  test "an X-Forwarded-For that the client sends cannot choose its address" do
    get root_path, headers: through_proxies(CLIENT, sent_by_client: "10.9.9.9, 6.6.6.6")

    assert_equal CLIENT, request.remote_ip
    assert_equal CLIENT, throttle_key("req/ip")
  end

  test "an address outside the trusted ranges is not skipped" do
    get root_path, headers: { "X-Forwarded-For" => "#{CLIENT}, 192.0.2.50, #{DOCKER_GATEWAY}" }

    assert_equal "192.0.2.50", request.remote_ip
  end

  test "throttles count each client behind the same Cloudflare edge on its own" do
    3.times do |i|
      post login_path, params: { email: "client#{i}@example.com" }, headers: through_proxies(CLIENT)
      assert_not_equal 429, response.status
    end

    post login_path, params: { email: "client9@example.com" }, headers: through_proxies(CLIENT)
    assert_response :too_many_requests

    post login_path, params: { email: "other@example.com" }, headers: through_proxies(OTHER_CLIENT)
    assert_not_equal 429, response.status
  end

  test "health checks are never throttled" do
    310.times { get "/up", headers: through_proxies(CLIENT) }

    assert_response :success
  end
end
