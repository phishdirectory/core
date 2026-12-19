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

  # The kill switch: the launch turns the flag on for everyone, and turning
  # it off in /admin/flipper closes /mcp again, also for an account that
  # had it on its own.
  test "turning the mcp_server flag off for everyone gives 403" do
    Flipper.enable(:mcp_server)
    rpc("tools/list")
    assert_response :success

    Flipper.disable(:mcp_server)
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

  CHECK_TOOLS = %w[pd_check_value pd_check_values pd_feedback pd_get_verdict pd_get_whois].freeze
  REVIEW_TOOLS = %w[pd_classify_review pd_get_next_review pd_mark_review_clean pd_skip_review].freeze
  ADMIN_TOOLS = %w[pd_search_cases pd_get_case pd_escalate_case pd_resolve_case pd_retry_submission
                   pd_search_protections pd_add_protection pd_remove_protection
                   pd_search_iok_indicators pd_update_iok_indicator].freeze

  def tool_names_by_level(per_account: true)
    %i[user trusted admin].to_h do |level|
      user = create_test_user(access_level: level)
      Flipper.enable(:mcp_server, user) if per_account
      rpc("tools/list", token: token_for(user, scopes: MCP_SCOPES))
      assert_response :success
      [ level, tool_names ]
    end
  end

  test "with the staff flag off, tools/list gives five names for a user, a trusted reviewer and an admin" do
    assert_not Flipper.enabled?(McpTools::Scopes::STAFF_FLAG), "the test database has the staff flag off"

    assert_equal({ user: CHECK_TOOLS, trusted: CHECK_TOOLS, admin: CHECK_TOOLS }, tool_names_by_level)
  end

  test "with the staff flag on, tools/list gives 5, 9 and 19 names" do
    Flipper.enable(McpTools::Scopes::STAFF_FLAG)
    names = tool_names_by_level

    assert_equal CHECK_TOOLS, names[:user]
    assert_equal (CHECK_TOOLS + REVIEW_TOOLS).sort, names[:trusted]
    assert_equal (CHECK_TOOLS + REVIEW_TOOLS + ADMIN_TOOLS).sort, names[:admin]
    assert_equal [ 5, 9, 19 ], names.values.map(&:size)
  end

  # The launch state (db/migrate/20261219230000_enable_mcp_features.rb): both
  # flags on for everyone, with no flag for one account. The account level
  # alone decides the tools.
  test "with both flags on for everyone, tools/list gives 5, 9 and 19 names by account level" do
    Flipper.enable(:mcp_server)
    Flipper.enable(McpTools::Scopes::STAFF_FLAG)

    names = tool_names_by_level(per_account: false)

    assert_equal [ 5, 9, 19 ], names.values.map(&:size)
    assert_equal (CHECK_TOOLS + REVIEW_TOOLS + ADMIN_TOOLS).sort, names[:admin]
  end

  # The confirmation round trip of a review tool on the 2026-07-28 protocol,
  # as a client that declares form elicitation makes it.
  test "pd_classify_review asks to confirm, and the answer with the sealed state makes the change" do
    reviewer = create_test_user(access_level: :trusted)
    Flipper.enable(:mcp_server, reviewer)
    Flipper.enable(McpTools::Scopes::STAFF_FLAG, reviewer)
    item = Phish::Domain.create!(domain: "confirm-#{SecureRandom.hex(3)}.com",
                                 verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))
    token = token_for(reviewer, scopes: "check review")
    meta = { "io.modelcontextprotocol/protocolVersion" => "2026-07-28",
             "io.modelcontextprotocol/clientInfo" => { name: "test", version: "1" },
             "io.modelcontextprotocol/clientCapabilities" => { elicitation: { form: {} } } }
    params = { name: "pd_classify_review", arguments: { item_id: item.public_id, scam_category: "impersonation" }, _meta: meta }
    headers = { "MCP-Protocol-Version" => "2026-07-28", "Mcp-Method" => "tools/call", "Mcp-Name" => "pd_classify_review" }

    rpc("tools/call", params, token: token, headers: headers)

    assert_response :success
    result = response.parsed_body["result"]
    assert_equal "input_required", result["resultType"], response.body
    assert_equal "elicitation/create", result.dig("inputRequests", "confirm", "method")
    assert_not item.classified_by?(reviewer)

    answer = { "confirm" => { action: "accept", content: { confirm: true } } }
    rpc("tools/call", params.merge(inputResponses: answer, requestState: result["requestState"]),
        token: token, headers: headers)

    assert_response :success
    assert_equal true, response.parsed_body.dig("result", "structuredContent", "changed"), response.body
    assert item.classified_by?(reviewer)
  end

  test "pd_classify_review on an older protocol refuses and names the page" do
    reviewer = create_test_user(access_level: :trusted)
    Flipper.enable(:mcp_server, reviewer)
    Flipper.enable(McpTools::Scopes::STAFF_FLAG, reviewer)
    item = Phish::Domain.create!(domain: "refuse-#{SecureRandom.hex(3)}.com",
                                 verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))

    rpc("tools/call", { name: "pd_classify_review", arguments: { item_id: item.public_id, scam_category: "impersonation" } },
        token: token_for(reviewer, scopes: "check review"))

    result = response.parsed_body["result"]
    assert result["isError"]
    assert_includes result.dig("content", 0, "text"), "cannot ask you to confirm"
    assert_includes result.dig("content", 0, "text"), "/dashboard/classifications/domain/#{item.public_id}"
    assert_not item.classified_by?(reviewer)
  end

  test "a tool call works and writes one api request with the tool and the intent" do
    assert_difference -> { ApiRequest.count }, 1 do
      rpc("tools/call", { name: "pd_check_value", arguments: { value: "example.com", intent: "The person asked if it is safe." } })
    end

    assert_response :success
    assert_equal "domain", response.parsed_body.dig("result", "structuredContent", "kind")
    row = ApiRequest.order(:created_at).last
    assert_equal @user, row.user
    assert_equal @application, row.authenticatable
    assert_equal "/mcp", row.request_path
    assert_equal "pd_check_value", row.mcp_tool
    assert_equal "The person asked if it is safe.", row.mcp_intent
  end

  test "a request that is not a tool call logs its method, and the intent is cut at 500 characters" do
    rpc("tools/list")
    assert_equal "tools/list", ApiRequest.order(:created_at).last.mcp_tool

    rpc("tools/call", { name: "pd_check_value", arguments: { value: "example.com", intent: "x" * 600 } })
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
      rpc("tools/call", { name: "pd_check_value\u0000x", arguments: { value: "example.com", intent: "Why\u0000 not" } })
    end
    row = ApiRequest.order(:created_at).last
    assert_equal "pd_check_valuex", row.mcp_tool
    assert_equal "Why not", row.mcp_intent

    body = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pd_check_value",' \
           '"arguments":{"value":"example.com","intent":"bad \\ud800 text"}}}'
    assert_difference -> { ApiRequest.count }, 1 do
      raw_rpc(body)
    end
    assert ApiRequest.order(:created_at).last.mcp_intent.to_s.valid_encoding?
  end

  test "a body over the size limit writes a row with no tool and no intent" do
    body = { jsonrpc: "2.0", id: 1, method: "tools/call",
             params: { name: "pd_check_value", arguments: { value: "example.com", intent: "x" * McpController::MAX_REQUEST_BYTES } } }.to_json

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

    rpc("tools/call", { name: "pd_check_value", arguments: { value: "example.com", intent: "Why." } })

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

    rpc("tools/call", { name: "pd_check_value", arguments: { value: "example.com" } })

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
    assert_includes response.body, "pd_check_values"
  end
end
