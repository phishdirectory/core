# frozen_string_literal: true

require "test_helper"

# POST /mcp: who may call it, what it answers, and what it logs.
class McpEndpointTest < ActionDispatch::IntegrationTest
  MCP_SCOPES = "check review cases protections iok"

  setup do
    @user = create_test_user
    Flipper.enable(:mcp_server, @user)
    @application = mcp_application
  end

  def mcp_application(dynamic: true)
    Doorkeeper::Application.create!(name: "Claude", redirect_uri: "https://claude.ai/api/mcp/auth_callback",
                                    confidential: !dynamic, dynamic: dynamic, scopes: dynamic ? "check" : "read")
  end

  def token_for(user = @user, application: @application, scopes: "check")
    Doorkeeper::AccessToken.create!(application: application, resource_owner_id: user&.id, scopes: scopes,
                                    expires_in: 2.hours)
  end

  def rpc(method, params = {}, token: token_for, headers: {})
    body = { jsonrpc: "2.0", id: 1, method: method, params: params }.to_json
    auth = token ? { "Authorization" => "Bearer #{token.respond_to?(:token) ? token.token : token}" } : {}
    post "/mcp", params: body, headers: {
      "Content-Type" => "application/json", "Accept" => "application/json, text/event-stream",
      "User-Agent" => "test-client/1.0"
    }.merge(auth, headers)
  end

  def tool_names
    response.parsed_body.dig("result", "tools").map { |tool| tool["name"] }.sort
  end

  test "401 without a token, with the resource metadata and the five scopes" do
    rpc("tools/list", token: nil)

    assert_response :unauthorized
    challenge = response.headers["WWW-Authenticate"]
    assert_includes challenge, %(resource_metadata="http://www.example.com/.well-known/oauth-protected-resource")
    assert_includes challenge, %(scope="#{MCP_SCOPES}")
    assert_equal "unauthorized", response.parsed_body.dig("error", "code")
  end

  test "401 for a token in the query string" do
    token = token_for
    post "/mcp?access_token=#{token.token}", params: { jsonrpc: "2.0", id: 1, method: "tools/list" }.to_json,
                                             headers: { "Content-Type" => "application/json",
                                                        "Accept" => "application/json, text/event-stream" }

    assert_response :unauthorized
  end

  test "401 with invalid_token for an unknown, expired or revoked token" do
    rpc("tools/list", token: "not-a-token")
    assert_response :unauthorized
    assert_includes response.headers["WWW-Authenticate"], %(error="invalid_token")

    expired = token_for.tap { |token| token.update!(created_at: 3.hours.ago) }
    rpc("tools/list", token: expired)
    assert_response :unauthorized

    revoked = token_for.tap(&:revoke)
    rpc("tools/list", token: revoked)
    assert_response :unauthorized
  end

  test "401 for a client_credentials token, which has no resource owner" do
    rpc("tools/list", token: token_for(nil))

    assert_response :unauthorized
  end

  test "403 insufficient_scope for a token with only read" do
    application = mcp_application(dynamic: false)

    rpc("tools/list", token: token_for(application: application, scopes: "read"))

    assert_response :forbidden
    assert_includes response.headers["WWW-Authenticate"], %(error="insufficient_scope")
  end

  test "403 for a token whose application is not dynamic, even with an mcp scope" do
    application = mcp_application(dynamic: false)

    rpc("tools/list", token: token_for(application: application, scopes: "check"))

    assert_response :forbidden
  end

  test "403 for a locked user" do
    @user.update!(locked_at: Time.current)

    rpc("tools/list")

    assert_response :forbidden
  end

  test "a refused request does not move the last api activity, and a served one does" do
    @user.update!(locked_at: Time.current, last_api_activity_at: nil)
    rpc("tools/list")
    assert_response :forbidden
    assert_nil @user.reload.last_api_activity_at

    @user.update!(locked_at: nil)
    Flipper.disable(:mcp_server, @user)
    rpc("tools/list")
    assert_response :forbidden
    assert_nil @user.reload.last_api_activity_at

    Flipper.enable(:mcp_server, @user)
    rpc("tools/list")
    assert_response :success
    assert @user.reload.last_api_activity_at.present?
  end

  test "403 with the mcp_server flag off" do
    Flipper.disable(:mcp_server, @user)

    rpc("tools/list")

    assert_response :forbidden
    assert_equal "mcp_disabled", response.parsed_body.dig("error", "code")
  end

  test "405 on get and delete" do
    get "/mcp"
    assert_response :method_not_allowed
    assert_equal "POST", response.headers["Allow"]

    delete "/mcp"
    assert_response :method_not_allowed
  end

  test "tools/list gives five names for a user, a trusted reviewer and an admin" do
    %i[user trusted admin].each do |level|
      user = create_test_user(access_level: level)
      Flipper.enable(:mcp_server, user)

      rpc("tools/list", token: token_for(user, scopes: MCP_SCOPES))

      assert_response :success
      assert_equal %w[pd_check pd_check_bulk pd_feedback pd_get_verdict pd_whois], tool_names, level
    end
  end

  test "a tool call works and writes one api request with the tool and the intent" do
    assert_difference -> { ApiRequest.count }, 1 do
      rpc("tools/call", { name: "pd_check", arguments: { value: "example.com", intent: "The person asked if it is safe." } })
    end

    assert_response :success
    assert_equal "domain", response.parsed_body.dig("result", "structuredContent", "kind")
    row = ApiRequest.order(:created_at).last
    assert_equal @user, row.user
    assert_equal @application, row.authenticatable
    assert_equal "/mcp", row.request_path
    assert_equal "pd_check", row.mcp_tool
    assert_equal "The person asked if it is safe.", row.mcp_intent
  end

  test "a request that is not a tool call logs its method, and the intent is cut at 500 characters" do
    rpc("tools/list")
    assert_equal "tools/list", ApiRequest.order(:created_at).last.mcp_tool

    rpc("tools/call", { name: "pd_check", arguments: { value: "example.com", intent: "x" * 600 } })
    assert_equal 500, ApiRequest.order(:created_at).last.mcp_intent.length
  end

  def raw_rpc(body)
    post "/mcp", params: body, headers: {
      "Content-Type" => "application/json", "Accept" => "application/json, text/event-stream",
      "Authorization" => "Bearer #{token_for.token}"
    }
  end

  test "a nul byte or a lone surrogate in the tool name or the intent still writes the row" do
    assert_difference -> { ApiRequest.count }, 1 do
      rpc("tools/call", { name: "pd_check\u0000x", arguments: { value: "example.com", intent: "Why\u0000 not" } })
    end
    row = ApiRequest.order(:created_at).last
    assert_equal "pd_checkx", row.mcp_tool
    assert_equal "Why not", row.mcp_intent

    body = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pd_check",' \
           '"arguments":{"value":"example.com","intent":"bad \\ud800 text"}}}'
    assert_difference -> { ApiRequest.count }, 1 do
      raw_rpc(body)
    end
    assert ApiRequest.order(:created_at).last.mcp_intent.to_s.valid_encoding?
  end

  test "a body over the size limit writes a row with no tool and no intent" do
    body = { jsonrpc: "2.0", id: 1, method: "tools/call",
             params: { name: "pd_check", arguments: { value: "example.com", intent: "x" * McpController::MAX_REQUEST_BYTES } } }.to_json

    assert_difference -> { ApiRequest.count }, 1 do
      raw_rpc(body)
    end

    assert_response :content_too_large
    row = ApiRequest.order(:created_at).last
    assert_nil row.mcp_tool
    assert_nil row.mcp_intent
  end

  test "no api request for a request without a token" do
    assert_no_difference -> { ApiRequest.count } do
      rpc("tools/list", token: nil)
    end
  end

  test "intent does not reach perform" do
    received = nil
    original = McpTools::Check.instance_method(:perform)
    McpTools::Check.define_method(:perform) do |**arguments|
      received = arguments
      original.bind_call(self, **arguments)
    end

    rpc("tools/call", { name: "pd_check", arguments: { value: "example.com", intent: "Why." } })

    assert_response :success
    assert_equal({ value: "example.com" }, received)
  ensure
    McpTools::Check.define_method(:perform, original)
  end

  test "whodunnit is the person's pd_id" do
    whodunnit = nil
    original = McpTools::Check.instance_method(:perform)
    McpTools::Check.define_method(:perform) do |**arguments|
      whodunnit = PaperTrail.request.whodunnit
      original.bind_call(self, **arguments)
    end

    rpc("tools/call", { name: "pd_check", arguments: { value: "example.com" } })

    assert_equal @user.pd_id, whodunnit
  ensure
    McpTools::Check.define_method(:perform, original)
  end
  test "a request on the 2026-07-28 protocol gets its answer" do
    meta = { "io.modelcontextprotocol/protocolVersion" => "2026-07-28",
             "io.modelcontextprotocol/clientInfo" => { name: "test", version: "1" },
             "io.modelcontextprotocol/clientCapabilities" => {} }

    rpc("tools/list", { _meta: meta }, headers: { "MCP-Protocol-Version" => "2026-07-28", "Mcp-Method" => "tools/list" })

    assert_response :success
    assert_includes response.body, "pd_check_bulk"
  end
end
