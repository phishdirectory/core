# frozen_string_literal: true

# The MCP server (McpTools::Server), over Streamable HTTP in stateless mode
# with JSON responses.
#
# It takes an OAuth access token from Doorkeeper, read only from the
# Authorization: Bearer header. A request with no valid token gets 401 and a
# WWW-Authenticate header that points to the protected resource metadata
# (RFC 9728), which is how an MCP client finds the sign-in.
#
# Each request with a known user writes one ApiRequest row
# (ApiRequestLogging), with the tool and the agent's intent.
class McpController < ActionController::API
  # Before the before_actions: a request that they refuse after the token is
  # known still writes its row. A request refused before that writes none,
  # because loggable_authenticatable is nil.
  include ApiRequestLogging

  INTENT_LENGTH = 500

  before_action :authenticate_oauth_token!, only: :create
  before_action :set_paper_trail_whodunnit, only: :create

  def create
    server = McpTools::Server.build(user: @current_user, application: @access_token.application,
                                    scopes: @scopes, request: request)
    transport = MCP::Server::Transports::StreamableHTTPTransport.new(
      server,
      stateless: true,
      enable_json_response: true,
      serve_subscriptions_listen: false,
      # The bearer token, not a cookie, signs the request in, so a page on
      # another origin gains nothing from a rebound host name. Rails checks
      # the Host header (config.hosts) before this runs.
      dns_rebinding_protection: false
    )

    request.body.rewind
    status, headers, body = transport.handle_request(request)
    headers.each { |name, value| response.headers[name] = value }
    render body: read_body(body), status: status, content_type: headers["Content-Type"] || "application/json"
  end

  # GET and DELETE /mcp. A stateless server has no event stream and no
  # session to end.
  def method_not_allowed
    response.headers["Allow"] = "POST"
    render_error("method_not_allowed", "Use POST.", status: :method_not_allowed)
  end

  private

  def authenticate_oauth_token!
    @access_token = Doorkeeper::OAuth::Token.authenticate(request, :from_bearer_authorization)

    if @access_token.nil? && request.authorization.blank?
      challenge
      render_error("unauthorized", "Sign in with OAuth. The WWW-Authenticate header names the metadata.",
                   status: :unauthorized)
    elsif @access_token.nil? || !@access_token.accessible?
      challenge(error: "invalid_token", description: "The access token is not valid, expired or was revoked")
      render_error("invalid_token", "The access token is not valid, expired or was revoked.", status: :unauthorized)
    elsif @access_token.resource_owner_id.nil? || (user = User.find_by(id: @access_token.resource_owner_id)).nil?
      challenge(error: "invalid_token", description: "The access token has no user")
      render_error("invalid_token", "The access token has no user. Sign in as a person.", status: :unauthorized)
    else
      authorize_user!(user)
    end
  end

  # The token is valid and has a user, so from here a refused request is
  # logged.
  def authorize_user!(user)
    @current_user = user
    @oauth_application = @access_token.application
    @scopes = McpTools::Scopes.expand(@access_token.scopes.to_s)

    if @scopes.empty?
      challenge(error: "insufficient_scope", description: "The token has no phish.directory MCP scope")
      render_error("insufficient_scope", "The token has no phish.directory MCP scope.", status: :forbidden)
    elsif !@oauth_application&.dynamic?
      render_error("invalid_client", "Only an MCP client can call this endpoint.", status: :forbidden)
    elsif !user.can_authenticate?
      render_error("account_inactive", "This account cannot sign in.", status: :forbidden)
    elsif !Flipper.enabled?(:mcp_server, user)
      render_error("mcp_disabled", "The MCP server is not on for this account.", status: :forbidden)
    end
  end

  def set_paper_trail_whodunnit
    PaperTrail.request.whodunnit = @current_user.pd_id
  end

  # RFC 6750 section 3 and RFC 9728 section 5.1. The challenge names every
  # MCP scope, so the person picks on the consent page.
  def challenge(error: nil, description: nil)
    metadata = Oauth::Metadata.from_request(request)
    parts = [ %(resource_metadata="#{metadata.resource_metadata_url}"), %(scope="#{McpTools::Scopes::NAMES.join(' ')}") ]
    parts << %(error="#{error}") if error
    parts << %(error_description="#{description}") if description
    response.headers["WWW-Authenticate"] = "Bearer #{parts.join(', ')}"
  end

  def render_error(code, message, status:)
    render json: { error: { code: code, message: message } }, status: status
  end

  # The transport answers with a list of strings, or with a stream body when
  # it sends server events (the 2026-07-28 protocol frames one exchange as
  # server events). The stream is read to the end, so no answer is lost.
  def read_body(body)
    return body.join if body.respond_to?(:join)

    buffer = StringIO.new
    body.call(buffer)
    buffer.string
  end

  def loggable_authenticatable
    @oauth_application
  end

  # The JSON-RPC method, or the tool name of a tools/call, and the intent
  # argument. A body that does not parse gives nil for both.
  def api_request_extra_attributes
    message = JSON.parse(request.raw_post)
    return { mcp_tool: nil, mcp_intent: nil } unless message.is_a?(Hash)

    params = message["params"].is_a?(Hash) ? message["params"] : {}
    tool = message["method"] == "tools/call" ? params["name"] : message["method"]
    arguments = params["arguments"].is_a?(Hash) ? params["arguments"] : {}
    intent = arguments["intent"]
    { mcp_tool: tool.is_a?(String) ? tool.first(255) : nil,
      mcp_intent: intent.is_a?(String) ? intent.first(INTENT_LENGTH) : nil }
  rescue JSON::ParserError
    { mcp_tool: nil, mcp_intent: nil }
  end
end
