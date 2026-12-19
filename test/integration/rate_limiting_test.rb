# frozen_string_literal: true

require "test_helper"

# The throttles pointed at the wrong paths. POST /auth/login is the magic link
# request, not the password check, and /auth/send_magic_link matched no route
# at all, so the rules named after password logins throttled magic links and
# the rules named after magic links never fired. The real password endpoint had
# nothing on it but the blanket per-IP rule.
class RateLimitingTest < ActionDispatch::IntegrationTest
  # Requests from loopback are safelisted, and integration tests come from
  # 127.0.0.1, so every request has to carry a routable source address for any
  # of this to be exercised at all.
  CLIENT_IP = "203.0.113.10"

  setup do
    # Rack::Attack counts in fixed windows that start at multiples of the
    # period, so requests that cross a boundary land in two buckets and never
    # reach the limit. Start every test at the top of an hour, which is a
    # boundary of every period below.
    travel_to Time.zone.at((Time.now.to_i / 1.hour.to_i + 1) * 1.hour.to_i)

    # The suite runs on a null store, which cannot count. Rack::Attack holds
    # its own handle on the store, so both have to be swapped.
    @original_rails_cache = Rails.cache
    @original_attack_store = Rack::Attack.cache.store

    store = ActiveSupport::Cache::MemoryStore.new
    Rails.cache = store
    Rack::Attack.cache.store = store

    @user = create_test_user
  end

  teardown do
    Rails.cache = @original_rails_cache
    Rack::Attack.cache.store = @original_attack_store
  end

  def from(ip = CLIENT_IP)
    { "REMOTE_ADDR" => ip }
  end

  def attempt_password_login(email: @user.email, ip: CLIENT_IP)
    post password_login_path,
         params: { email: email, password: "wrong-password" },
         headers: from(ip)
  end

  # ===========================================
  # Password login
  # ===========================================

  test "repeated password attempts from one source are throttled" do
    5.times { attempt_password_login }

    attempt_password_login

    assert_response :too_many_requests
  end

  test "the throttle response tells the client when to retry" do
    6.times { attempt_password_login }

    assert_response :too_many_requests
    assert response.headers["Retry-After"].present?
    assert_equal "0", response.headers["X-RateLimit-Remaining"]
  end

  # This is the rule that matters. Bucketing only by IP means an attacker with
  # a pool of addresses gets unlimited attempts against one account.
  test "attempts against one account are throttled even from many addresses" do
    6.times { |i| attempt_password_login(ip: "203.0.113.#{100 + i}") }

    attempt_password_login(ip: "203.0.113.200")

    assert_response :too_many_requests
  end

  test "a single attempt reaches the application rather than the throttle" do
    attempt_password_login

    assert_not_equal 429, response.status,
                     "the first attempt must be handled by the controller, not rejected"
  end

  # ===========================================
  # Magic links
  # ===========================================

  test "magic link requests are throttled" do
    3.times { post login_path, params: { email: @user.email }, headers: from }

    post login_path, params: { email: @user.email }, headers: from

    assert_response :too_many_requests
  end

  test "a first magic link request is allowed through" do
    post login_path, params: { email: @user.email }, headers: from

    assert_response :redirect
  end

  # ===========================================
  # Password reset
  # ===========================================

  test "password reset requests are throttled" do
    3.times { post forgot_password_path, params: { email: @user.email }, headers: from }

    post forgot_password_path, params: { email: @user.email }, headers: from

    assert_response :too_many_requests
  end

  # ===========================================
  # Unauthenticated API probing
  # ===========================================

  test "unauthenticated api requests are bounded by source" do
    30.times do
      get api_v1_domain_check_path, params: { domain: "x.com" }, headers: from.merge("HTTP_USER_AGENT" => "probe/1.0")
    end

    get api_v1_domain_check_path, params: { domain: "x.com" }, headers: from.merge("HTTP_USER_AGENT" => "probe/1.0")

    assert_response :too_many_requests,
                    "per-key buckets do not bound an attacker who sends a new bogus key each time"
  end

  test "api key buckets are named by a digest of the key, not the key" do
    plaintext_key = @user.user_api_keys.create!(name: "Test Key").plaintext_key

    get api_v1_domain_check_path, params: { domain: "x.com" },
                                  headers: from.merge(api_headers(api_key: plaintext_key))

    keys = Rails.cache.instance_variable_get(:@data).keys
    assert keys.any? { |key| key.include?(SecretDigest.call(plaintext_key)) }
    assert keys.none? { |key| key.include?(plaintext_key) }
  end

  # ===========================================
  # The store
  # ===========================================

  test "the throttle store is the shared cache, not a per-process one" do
    assert_not_instance_of ActiveSupport::Cache::MemoryStore, @original_attack_store,
                           "an in-process store multiplies every limit by the worker count"
  end

  test "every throttled path is a real POST route" do
    Rack::Attack::THROTTLED_POST_PATHS.each do |path|
      route = Rails.application.routes.recognize_path(path, method: :post)
      assert route[:controller].present?, "#{path} matches no POST route"
    end
  end

  # ===========================================
  # MCP OAuth
  # ===========================================

  PLATFORM_IP = "160.79.105.1"

  test "the throttled post paths have not changed" do
    assert_equal %w[/auth/password_login /auth/login /auth/password/forgot /signup], Rack::Attack::THROTTLED_POST_PATHS
  end

  test "unauthenticated mcp oauth requests are bounded by source" do
    30.times { get "/.well-known/oauth-authorization-server", headers: from }
    assert_response :success

    get "/.well-known/oauth-authorization-server", headers: from

    assert_response :too_many_requests
  end

  test "client registration is bounded by source" do
    10.times { post "/oauth/register", params: "{}", headers: from.merge("Content-Type" => "application/json") }
    assert_response :bad_request

    post "/oauth/register", params: "{}", headers: from.merge("Content-Type" => "application/json")

    assert_response :too_many_requests
  end

  test "a format suffix does not skip the registration limit" do
    10.times { post "/oauth/register.json", params: "{}", headers: from.merge("Content-Type" => "application/json") }

    post "/oauth/register.json", params: "{}", headers: from.merge("Content-Type" => "application/json")

    assert_response :too_many_requests
  end

  test "a format suffix does not skip the unauthenticated limit" do
    30.times { post "/oauth/token.json", params: { grant_type: "authorization_code", code: "x" }, headers: from }

    post "/oauth/token.json", params: { grant_type: "authorization_code", code: "x" }, headers: from

    assert_response :too_many_requests
  end

  test "any format suffix on token or authorize does not skip the unauthenticated limit" do
    30.times { post "/oauth/token.x-y", params: { grant_type: "authorization_code", code: "x" }, headers: from }
    post "/oauth/token.x-y", params: { grant_type: "authorization_code", code: "x" }, headers: from
    assert_response :too_many_requests

    get "/oauth/authorize.x-y", headers: from
    assert_response :too_many_requests
  end

  test "a basic header with no secret does not skip the unauthenticated limit" do
    application = Doorkeeper::Application.create!(name: "Pub", redirect_uri: "https://example.com/cb",
                                                  confidential: false, dynamic: true, scopes: "check")
    basic = ActionController::HttpAuthentication::Basic.encode_credentials(application.uid, "")

    31.times { post "/oauth/token", params: { grant_type: "authorization_code", code: "x" }, headers: from.merge("Authorization" => basic) }

    assert_response :too_many_requests
  end

  test "a client_credentials body under another query grant does not skip the unauthenticated limit" do
    31.times do
      post "/oauth/token?grant_type=authorization_code", params: { grant_type: "client_credentials", code: "x" }, headers: from
    end

    assert_response :too_many_requests
  end

  test "a confidential client that authenticates is not limited by the mcp rules" do
    application = Doorkeeper::Application.create!(name: "Partner", redirect_uri: "https://example.com/cb", scopes: "read")

    31.times do
      post "/oauth/token", params: { grant_type: "refresh_token", refresh_token: "unknown", client_id: application.uid,
                                     client_secret: application.secret }, headers: from
      assert_not_equal 429, response.status
    end

    basic = ActionController::HttpAuthentication::Basic.encode_credentials(application.uid, application.secret)
    31.times do
      post "/oauth/revoke", params: { token: "unknown" }, headers: from.merge("Authorization" => basic)
      assert_not_equal 429, response.status
    end
  end

  test "the claude platform range is not throttled and does not count toward req/ip" do
    301.times do
      get "/.well-known/oauth-protected-resource", headers: from(PLATFORM_IP)
      assert_response :success
    end
  end

  test "client_credentials token requests are not limited by the mcp rules" do
    application = Doorkeeper::Application.create!(name: "Partner", redirect_uri: "https://example.com/cb", scopes: "read")

    31.times do
      post "/oauth/token", params: { grant_type: "client_credentials", client_id: application.uid,
                                     client_secret: application.secret }, headers: from
      assert_response :success
    end
  end

  test "an mcp request with a token is not an unauthenticated request" do
    request = Rack::Attack::Request.new(Rack::MockRequest.env_for("/mcp", method: "POST", "HTTP_AUTHORIZATION" => "Bearer x"))
    assert_not Rack::Attack.mcp_unauthenticated?(request)

    request = Rack::Attack::Request.new(Rack::MockRequest.env_for("/mcp", method: "POST"))
    assert Rack::Attack.mcp_unauthenticated?(request)
  end

  test "every mcp oauth path is a real route" do
    Rack::Attack::MCP_OAUTH_PATHS.each do |path|
      method = path == "/oauth/authorize" ? :get : :post
      route = Rails.application.routes.recognize_path(path, method: method)
      assert route[:controller].present?, "#{path} matches no route"
    end
  end
  # ===========================================
  # MCP tokens
  # ===========================================

  def mcp_post(token, ip: CLIENT_IP)
    post "/mcp", params: { jsonrpc: "2.0", id: 1, method: "tools/list" }.to_json,
                 headers: from(ip).merge("Content-Type" => "application/json", "Authorization" => "Bearer #{token}")
  end

  test "mcp requests are throttled per token, 60 in 10 seconds" do
    60.times { mcp_post("token-a") }
    assert_not_equal 429, response.status

    mcp_post("token-a")
    assert_response :too_many_requests

    mcp_post("token-b")
    assert_not_equal 429, response.status, "another token has its own bucket"
  end

  test "an mcp token keeps its bucket from another address" do
    60.times { |i| mcp_post("token-a", ip: "203.0.113.#{i % 50 + 1}") }

    mcp_post("token-a", ip: "198.51.100.7")

    assert_response :too_many_requests
  end

  test "the mcp token limits match the api limits" do
    { "mcp/burst" => [ 60, 10.seconds ], "mcp/minute" => [ 200, 1.minute ], "mcp/hour" => [ 1000, 1.hour ] }.each do |name, (limit, period)|
      throttle = Rack::Attack.throttles.fetch(name)
      assert_equal limit, throttle.limit, name
      assert_equal period.to_i, throttle.period.to_i, name
    end
  end

  test "the mcp bucket of an unknown token is a digest of it, for any request to /mcp with a token" do
    env = ->(path, method, header) { Rack::MockRequest.env_for(path, method: method, "HTTP_AUTHORIZATION" => header) }

    assert_equal SecretDigest.call("secret-token"),
                 Rack::Attack.mcp_token_bucket(Rack::Attack::Request.new(env.call("/mcp", "POST", "Bearer secret-token")))
    assert_equal SecretDigest.call("secret-token"),
                 Rack::Attack.mcp_token_bucket(Rack::Attack::Request.new(env.call("/mcp", "GET", "Bearer secret-token")))
    assert_nil Rack::Attack.mcp_token_bucket(Rack::Attack::Request.new(env.call("/mcp", "POST", nil)))
    assert_nil Rack::Attack.mcp_token_bucket(Rack::Attack::Request.new(env.call("/api/v1/health", "POST", "Bearer secret-token")))
  end

  test "the mcp bucket of a valid token is its user" do
    token = mcp_token

    request = Rack::Attack::Request.new(Rack::MockRequest.env_for("/mcp", method: "POST",
                                                                  "HTTP_AUTHORIZATION" => "Bearer #{token.token}"))

    assert_equal "user:#{@user.id}", Rack::Attack.mcp_token_bucket(request)
  end

  def mcp_token(previous_refresh_token: "")
    @mcp_application ||= Doorkeeper::Application.create!(name: "Claude", redirect_uri: "https://claude.ai/api/mcp/auth_callback",
                                                         confidential: false, dynamic: true, scopes: "check")
    Doorkeeper::AccessToken.create!(application: @mcp_application, resource_owner_id: @user.id, scopes: "check",
                                    expires_in: 2.hours, use_refresh_token: true,
                                    previous_refresh_token: previous_refresh_token)
  end

  test "after a refresh, the new token shares the bucket of the old token" do
    old_token = mcp_token
    60.times { mcp_post(old_token.token) }
    assert_not_equal 429, response.status

    new_token = mcp_token(previous_refresh_token: old_token.refresh_token)
    old_token.revoke
    mcp_post(new_token.token)

    assert_response :too_many_requests
  end

  # A throttle with the same rule and a smaller limit, so a test does not
  # send thousands of requests.
  def with_limit(name, limit)
    original = Rack::Attack.throttles.fetch(name)
    Rack::Attack.throttles[name] = Rack::Attack::Throttle.new(name, limit: limit, period: original.period, &original.block)
    yield
  ensure
    Rack::Attack.throttles[name] = original
  end

  test "requests with tokens from the claude platform range share one limit, 3000 a minute" do
    throttle = Rack::Attack.throttles.fetch("mcp/platform/token")
    assert_equal [ 3_000, 1.minute.to_i ], [ throttle.limit, throttle.period.to_i ]

    with_limit("mcp/platform/token", 5) do
      5.times { |i| mcp_post("fake-#{i}", ip: PLATFORM_IP) }
      assert_not_equal 429, response.status

      mcp_post("fake-new", ip: PLATFORM_IP)
      assert_response :too_many_requests
    end
  end

  test "get and delete /mcp with a token from the claude platform range do not count toward req/ip" do
    301.times do |i|
      process(i.even? ? :get : :delete, "/mcp", headers: from(PLATFORM_IP).merge("Authorization" => "Bearer token-#{i}"))
    end

    assert_not_equal 429, response.status
  end

  test "get /mcp with a token counts in the bucket of the token" do
    61.times { get "/mcp", headers: from.merge("Authorization" => "Bearer token-a") }

    assert_response :too_many_requests
  end

  test "/mcp is not one of the throttled post paths" do
    assert_not_includes Rack::Attack::THROTTLED_POST_PATHS, "/mcp"
  end
  test "mcp calls with a token from the claude platform range do not count toward req/ip" do
    301.times { |i| mcp_post("token-#{i}", ip: PLATFORM_IP) }

    assert_not_equal 429, response.status
  end

  test "mcp calls with a token from another address still count toward req/ip" do
    300.times { |i| mcp_post("token-#{i}") }

    mcp_post("token-new")

    assert_response :too_many_requests
  end
end
