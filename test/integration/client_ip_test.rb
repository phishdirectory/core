# frozen_string_literal: true

require "test_helper"

# In production a request reaches Puma through Cloudflare, Traefik on alastor
# and Thruster (config/client_ip.rb). Puma sees Thruster on loopback, and
# X-Forwarded-For ends with the edge that Traefik saw and the Docker gateway.
# These tests send the headers that Thruster passes on, and check that
# request.remote_ip and the Rack::Attack keys are the client, and that nothing
# a client sends can choose them.
class ClientIpTest < ActionDispatch::IntegrationTest
  CLIENT = "203.0.113.7"
  OTHER_CLIENT = "198.51.100.23"
  FORGED = "6.6.6.6"
  CLOUDFLARE_EDGE = "172.68.10.20"   # in 172.64.0.0/13
  CLOUDFLARE_EGRESS = "104.28.1.2"   # in 104.24.0.0/14, a Worker's subrequest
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

  # The headers Thruster passes to Puma for a request from +client+ that came
  # through Cloudflare. +sent_by_client+ is an X-Forwarded-For that the client
  # wrote itself, which Cloudflare keeps on the left.
  def through_cloudflare(client, sent_by_client: nil, **extra)
    chain = [ sent_by_client, client, CLOUDFLARE_EDGE, DOCKER_GATEWAY ].compact
    { "X-Forwarded-For" => chain.join(", "), "CF-Connecting-IP" => client }.merge(extra)
  end

  def throttle_key(name)
    Rack::Attack.throttles.fetch(name).block.call(Rack::Attack::Request.new(request.env))
  end

  def assert_login_throttled_after_three(headers)
    3.times do |i|
      post login_path, params: { email: "client#{i}@example.com" }, headers: headers
      assert_not_equal 429, response.status
    end

    post login_path, params: { email: "client9@example.com" }, headers: headers
    assert_response :too_many_requests
  end

  test "a request through Cloudflare is the CF-Connecting-IP client" do
    get root_path, headers: through_cloudflare(CLIENT)

    assert_equal CLIENT, request.remote_ip
    assert_equal CLIENT, throttle_key("req/ip")
  end

  test "an X-Forwarded-For that the client sends cannot choose its address" do
    get root_path, headers: through_cloudflare(CLIENT, sent_by_client: "10.9.9.9, #{FORGED}")

    assert_equal CLIENT, request.remote_ip
    assert_equal CLIENT, throttle_key("req/ip")
  end

  test "a Forwarded header is ignored" do
    get root_path, headers: through_cloudflare(CLIENT, "Forwarded" => "for=#{FORGED};host=evil.example;proto=http")

    assert_equal CLIENT, request.remote_ip
    assert_not_equal FORGED, request.ip
    assert_not_equal "evil.example", request.host
  end

  test "Forwarded for=127.0.0.1 does not reach the localhost safelist" do
    assert_login_throttled_after_three(through_cloudflare(CLIENT, "Forwarded" => "for=127.0.0.1"))
  end

  test "a client with a Cloudflare address cannot choose its address with X-Forwarded-For" do
    # A Worker's subrequest: it comes from a Cloudflare address, and its
    # X-Forwarded-For is whatever the Worker wrote.
    get root_path, headers: through_cloudflare(CLOUDFLARE_EGRESS, sent_by_client: FORGED)

    assert_equal CLOUDFLARE_EGRESS, request.remote_ip

    get root_path, headers: { "X-Forwarded-For" => "#{FORGED}, #{CLOUDFLARE_EGRESS}, #{CLOUDFLARE_EDGE}, #{DOCKER_GATEWAY}" }

    assert_equal CLOUDFLARE_EDGE, request.remote_ip
  end

  test "a direct request with a forged CF-Connecting-IP is the peer that Traefik saw" do
    # Traefik does not trust a direct peer, so it replaces X-Forwarded-For.
    get root_path, headers: { "X-Forwarded-For" => "#{CLIENT}, #{DOCKER_GATEWAY}", "CF-Connecting-IP" => FORGED }

    assert_equal CLIENT, request.remote_ip
    assert_equal CLIENT, throttle_key("req/ip")
  end

  test "a CF-Connecting-IP that is not an address falls back to the edge" do
    get root_path, headers: through_cloudflare(CLIENT, "CF-Connecting-IP" => "not-an-ip")

    assert_equal CLOUDFLARE_EDGE, request.remote_ip
  end

  test "a Client-IP that does not match X-Forwarded-For does not raise" do
    get root_path, headers: through_cloudflare(CLIENT, "Client-IP" => FORGED)

    assert_response :success
    assert_equal CLIENT, request.remote_ip
  end

  test "an address outside our own hops is the edge" do
    get root_path, headers: { "X-Forwarded-For" => "#{CLIENT}, 192.0.2.50, #{DOCKER_GATEWAY}" }

    assert_equal "192.0.2.50", request.remote_ip
  end

  test "a request with no proxy headers is its peer" do
    get root_path, env: { "REMOTE_ADDR" => CLIENT }

    assert_equal CLIENT, request.remote_ip
  end

  test "throttles count each client behind the same Cloudflare edge on its own" do
    assert_login_throttled_after_three(through_cloudflare(CLIENT))

    post login_path, params: { email: "other@example.com" }, headers: through_cloudflare(OTHER_CLIENT)
    assert_not_equal 429, response.status
  end

  test "health checks are never throttled" do
    310.times { get "/up", headers: through_cloudflare(CLIENT) }

    assert_response :success
  end
end
