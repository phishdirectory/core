# frozen_string_literal: true

class Rack::Attack
  ### Client address ###
  #
  # Rack's req.ip trusts only loopback and the private ranges, so behind
  # Cloudflare it is a Cloudflare edge, and every client behind one edge would
  # share one bucket. ClientIp (config/client_ip.rb) runs before this
  # middleware and finds the client, so key every rule on its answer.
  class Request
    def remote_ip
      @remote_ip ||= (env["action_dispatch.remote_ip"] || ip).to_s
    end
  end

  ### Configure Cache ###
  #
  # Must be the shared cache, not a per-process one. With an in-process
  # MemoryStore every limit below was enforced per Puma worker, so the real
  # ceiling was the configured limit multiplied by the worker count, and every
  # counter reset on deploy.
  Rack::Attack.cache.store = Rails.cache

  ### Throttle Spammy Clients ###
  # If any single client IP is making tons of requests, then they're
  # having a problem that we can help with. (Alarm bells ring)
  # Anthropic's servers send the sign-in, discovery and MCP requests of every
  # claude.ai user from one small range, so they skip this rule (see the MCP
  # rules below). A /mcp call with a token from there is limited per token,
  # and all of them together by mcp/platform/token.
  throttle("req/ip", limit: 300, period: 5.minutes) do |req|
    next if req.path.start_with?("/assets")
    next if mcp_platform?(req) && (mcp_unauthenticated?(req) || mcp_token_request?(req))

    req.remote_ip
  end

  ### Prevent Brute-Force Login Attacks ###
  #
  # The POST paths the throttles below watch. A throttle on a path that no
  # route serves never fires, so test/integration/rate_limiting_test.rb checks
  # each one against the routes.
  PASSWORD_LOGIN_PATH = "/auth/password_login"
  MAGIC_LINK_PATH = "/auth/login"
  FORGOT_PASSWORD_PATH = "/auth/password/forgot"
  SIGNUP_PATH = "/signup"
  THROTTLED_POST_PATHS = [ PASSWORD_LOGIN_PATH, MAGIC_LINK_PATH, FORGOT_PASSWORD_PATH, SIGNUP_PATH ].freeze

  def self.normalized_email(req)
    req.params["email"].to_s.downcase.gsub(/\s+/, "")
  end

  throttle("password_logins/ip", limit: 5, period: 20.seconds) do |req|
    req.remote_ip if req.path == PASSWORD_LOGIN_PATH && req.post?
  end

  # Per-account, so rotating source IPs does not buy an attacker unlimited
  # attempts against one person's password.
  throttle("password_logins/email", limit: 5, period: 20.seconds) do |req|
    normalized_email(req).presence if req.path == PASSWORD_LOGIN_PATH && req.post?
  end

  # A slower sustained limit on top of the burst limit above.
  throttle("password_logins/email/hourly", limit: 20, period: 1.hour) do |req|
    normalized_email(req).presence if req.path == PASSWORD_LOGIN_PATH && req.post?
  end

  ### Magic Link Rate Limiting ###
  throttle("magic_links/ip", limit: 3, period: 1.minute) do |req|
    req.remote_ip if req.path == MAGIC_LINK_PATH && req.post?
  end

  throttle("magic_links/email", limit: 3, period: 5.minutes) do |req|
    normalized_email(req).presence if req.path == MAGIC_LINK_PATH && req.post?
  end

  ### Password reset ###
  # Also unthrottled until now, and it sends mail to an address the caller
  # chooses.
  throttle("password_resets/ip", limit: 5, period: 1.hour) do |req|
    req.remote_ip if req.path == FORGOT_PASSWORD_PATH && req.post?
  end

  throttle("password_resets/email", limit: 3, period: 1.hour) do |req|
    normalized_email(req).presence if req.path == FORGOT_PASSWORD_PATH && req.post?
  end

  ### API Rate Limiting (Sliding Window with Burst Support) ###
  #
  # Multi-tier rate limiting allows bursts while enforcing sustained limits:
  # - Burst:    60 requests per 10 seconds (allows quick bursts)
  # - Short:   200 requests per minute (smooths out usage)
  # - Hourly: 1000 requests per hour (overall cap)
  #
  # All tiers must pass - hitting any limit triggers throttling.
  #
  # NOTE: Upstream services have their own limits (see service classes):
  # - VirusTotal:        4/min, 500/day (most restrictive)
  # - URLScan:           60/min, 100/hour, 1000/day
  # - Google Safe Browsing: 100/min, 10000/day
  # - Walshy:            30/min, 500/hour (conservative)
  #
  # The aggregator gracefully handles rate-limited services and returns
  # results from available services. Responses include rate_limited_services
  # when applicable.

  # Buckets on the key read from the same places the API controllers read it,
  # so a key sent as ?api_key= gets its own bucket instead of counting as
  # unauthenticated.
  def self.api_request?(req)
    req.path.start_with?("/api/") && !req.path.start_with?("/api/v1/health")
  end

  # The bucket for an API request: a digest of its key, so the plaintext key
  # never becomes part of a cache key.
  def self.api_key_bucket(req)
    return unless api_request?(req)

    key = ApiCredential.from(req)
    SecretDigest.call(key) if key
  end

  # Burst limit - allows quick bursts of requests
  throttle("api/burst", limit: 60, period: 10.seconds) do |req|
    api_key_bucket(req)
  end

  # Short-term limit - smooths out request patterns
  throttle("api/minute", limit: 200, period: 1.minute) do |req|
    api_key_bucket(req)
  end

  # Hourly limit - overall cap per API key
  throttle("api/hour", limit: 1000, period: 1.hour) do |req|
    api_key_bucket(req)
  end

  # The per-key limits above bucket on the credential itself, so probing with a
  # different invalid key each time lands in a fresh bucket every request. This
  # bounds unauthenticated API traffic by source instead.
  throttle("api/unauthenticated/ip", limit: 30, period: 1.minute) do |req|
    req.remote_ip if api_request?(req) && ApiCredential.from(req).blank?
  end

  ### MCP OAuth ###
  #
  # MCP clients discover, register and sign in without a credential, so these
  # requests are bounded by source. A token request with the
  # client_credentials grant comes from a confidential client with its own
  # secret, and is not one of them.
  MCP_OAUTH_PATHS = %w[/oauth/register /oauth/authorize /oauth/token /oauth/revoke].freeze
  MCP_REGISTER_PATH = "/oauth/register"
  # Where claude.ai's servers send their requests from.
  MCP_PLATFORM_RANGE = IPAddr.new("160.79.104.0/21")

  # The path without a format suffix or a trailing slash. Rails serves
  # /oauth/token.json (and any other suffix) from the same action, so a rule
  # that compares the raw path would miss it.
  def self.mcp_path(req)
    req.path.sub(%r{\.[^/.]+\z}, "").chomp("/")
  end

  def self.mcp_unauthenticated?(req)
    path = mcp_path(req)
    return req.get_header("HTTP_AUTHORIZATION").blank? if path == "/mcp"
    return true if req.path.start_with?("/.well-known/")
    return false unless MCP_OAUTH_PATHS.include?(path)

    !confidential_client?(req, path)
  end

  # A token or revoke request that carries a client secret comes from a
  # confidential client, which keeps the limits it had before (req/ip).
  # The parameters are read the way Rails reads them (the query string wins
  # over the body), so a request cannot show Rack::Attack one grant and
  # Doorkeeper another. A Basic header counts only when it holds a secret.
  def self.confidential_client?(req, path)
    return false unless path == "/oauth/token" || path == "/oauth/revoke"

    params = rails_params(req)
    return true if params["grant_type"] == "client_credentials"

    params["client_secret"].present? || basic_secret?(req)
  end

  def self.rails_params(req)
    ActionDispatch::Request.new(req.env).parameters
  rescue ActionController::BadRequest, ActionDispatch::Http::Parameters::ParseError
    {}
  end

  def self.basic_secret?(req)
    header = req.get_header("HTTP_AUTHORIZATION").to_s
    return false unless header.start_with?("Basic ")

    _id, secret = Base64.decode64(header.delete_prefix("Basic ")).split(":", 2)
    secret.present?
  end

  def self.mcp_platform?(req)
    MCP_PLATFORM_RANGE.include?(req.remote_ip)
  rescue IPAddr::InvalidAddressError
    false
  end

  throttle("mcp/platform", limit: 3_000, period: 1.minute) do |req|
    "platform" if mcp_platform?(req) && mcp_unauthenticated?(req)
  end

  throttle("mcp/unauthenticated/ip", limit: 30, period: 1.minute) do |req|
    req.remote_ip if !mcp_platform?(req) && mcp_unauthenticated?(req)
  end

  throttle("oauth_register/ip", limit: 10, period: 1.minute) do |req|
    req.remote_ip if mcp_path(req) == MCP_REGISTER_PATH && req.post? && !mcp_platform?(req)
  end

  ### MCP tokens ###
  #
  # A request to /mcp with a token gets the limits of the JSON API, per
  # person. One request is one tool call, so a pd_check_values of 100 values
  # counts once, as a bulk API request does. A request without a token is
  # limited by the MCP OAuth rules above. GET and DELETE count the same as
  # POST, so the rules for one method are the rules for all.

  def self.mcp_token_request?(req)
    mcp_path(req) == "/mcp" && req.get_header("HTTP_AUTHORIZATION").present?
  end

  # How long the owner of a token is kept in the cache. A token is refreshed
  # every 2 hours, so a short time costs one query a minute for each token.
  MCP_TOKEN_OWNER_TTL = 1.minute

  # The bucket of a request to /mcp with a token. A valid token counts for
  # its person ("user:<id>"), so a refreshed token keeps the counts of the
  # old one. Any other token counts for a digest of itself, so the plaintext
  # token never becomes part of a cache key.
  def self.mcp_token_bucket(req)
    return unless mcp_token_request?(req)

    digest = SecretDigest.call(req.get_header("HTTP_AUTHORIZATION").to_s.sub(/\ABearer\s+/i, ""))
    owner = Rails.cache.fetch("rack_attack/mcp_token_owner/#{digest}", expires_in: MCP_TOKEN_OWNER_TTL) do
      mcp_token_owner(req).to_s
    end
    owner.present? ? "user:#{owner}" : digest
  end

  # The person of a valid bearer token, or nil. It only reads: unlike
  # Doorkeeper::OAuth::Token.authenticate, by_token does not revoke the
  # previous refresh token.
  def self.mcp_token_owner(req)
    plaintext = Doorkeeper::OAuth::Token.from_bearer_authorization(ActionDispatch::Request.new(req.env))
    token = Doorkeeper.config.access_token_model.by_token(plaintext) if plaintext.present?
    token.resource_owner_id if token&.accessible?
  end

  # mcp_token_bucket gives a new bucket for each token that is not valid, so
  # a caller in the claude.ai range that sends a new made-up token each time
  # skips req/ip and every per-token limit. This limit holds all of the
  # requests with a token from there, sized like mcp/platform.
  throttle("mcp/platform/token", limit: 3_000, period: 1.minute) do |req|
    "platform" if mcp_platform?(req) && mcp_token_request?(req)
  end

  throttle("mcp/burst", limit: 60, period: 10.seconds) do |req|
    mcp_token_bucket(req)
  end

  throttle("mcp/minute", limit: 200, period: 1.minute) do |req|
    mcp_token_bucket(req)
  end

  throttle("mcp/hour", limit: 1000, period: 1.hour) do |req|
    mcp_token_bucket(req)
  end

  ### Public XARF Utility ###
  #
  # /xarf is unauthenticated, and every report it generates runs a real check
  # against VirusTotal, URLScan and the rest. Those have their own upstream
  # quotas, so an unthrottled public form is a way to drain them. These limits
  # are generous for a person reporting a phishing site and useless as a
  # quota drain. Loading the empty form is a plain page view and is not counted.
  def self.xarf_lookup?(req)
    return false unless req.path == "/xarf" || req.path.start_with?("/xarf/")

    req.post? || req.path == "/xarf/download"
  end

  throttle("xarf/ip", limit: 10, period: 1.minute) do |req|
    req.remote_ip if xarf_lookup?(req)
  end

  throttle("xarf/ip/hourly", limit: 60, period: 1.hour) do |req|
    req.remote_ip if xarf_lookup?(req)
  end

  ### Signup Throttling ###
  throttle("signups/ip", limit: 5, period: 1.hour) do |req|
    req.remote_ip if req.path == SIGNUP_PATH && req.post?
  end

  ### Blocklist Bad Actors ###
  # Block requests from bad IPs (configured elsewhere)
  # blocklist("block bad IPs") do |req|
  #   BadIp.exists?(req.remote_ip)
  # end

  ### Safelist Trusted IPs ###
  # Health checks: Traefik on alastor polls /up on both slots every 5 seconds,
  # and the deploy script polls it on loopback. They must never count against
  # req/ip or be throttled.
  safelist("health checks") do |req|
    req.path == "/up"
  end

  # Always allow requests from localhost in development. Only there: in
  # production every request reaches Puma from loopback.
  safelist("allow from localhost") do |req|
    Rails.env.development? && (req.remote_ip == "127.0.0.1" || req.remote_ip == "::1")
  end

  ### Custom Response ###
  self.throttled_responder = lambda do |request|
    match_data = request.env["rack.attack.match_data"]
    now = match_data[:epoch_time]
    headers = {
      "Content-Type" => "application/json",
      "Retry-After" => (match_data[:period] - (now % match_data[:period])).to_s,
      "X-RateLimit-Limit" => match_data[:limit].to_s,
      "X-RateLimit-Remaining" => "0",
      "X-RateLimit-Reset" => (now + (match_data[:period] - now % match_data[:period])).to_s
    }

    [ 429, headers, [ { error: "Rate limit exceeded. Retry later." }.to_json ] ]
  end
end

# Log blocked and throttled requests
ActiveSupport::Notifications.subscribe("throttle.rack_attack") do |_name, _start, _finish, _id, payload|
  req = payload[:request]
  Rails.logger.warn "[Rack::Attack] Throttled #{req.remote_ip} - #{req.request_method} #{req.path}"
end

ActiveSupport::Notifications.subscribe("blocklist.rack_attack") do |_name, _start, _finish, _id, payload|
  req = payload[:request]
  Rails.logger.warn "[Rack::Attack] Blocked #{req.remote_ip} - #{req.request_method} #{req.path}"
end
