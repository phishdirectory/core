# frozen_string_literal: true

require "test_helper"

class McpTools::ConfirmationTest < ActiveSupport::TestCase
  MESSAGE = "Classify example.com (dom_x) as Impersonation Scams?"

  setup do
    @user = create_test_user(access_level: :trusted)
  end

  def confirm(context, message: MESSAGE, version: nil)
    McpTools::Confirmation.new(context, user: @user).call(message, version: version)
  end

  def question(version: nil) = confirm(mcp_modern_context(@user), version: version)

  def answer(response, state: question.request_state, version: nil)
    confirm(mcp_modern_context(@user, input_responses: response, request_state: state), version: version)
  end

  test "a client that cannot ask gets :unsupported" do
    assert_equal :unsupported, confirm({ user: @user, scopes: [ "review" ] }), "the legacy protocol gives a Hash context"
    assert_equal :unsupported, confirm(nil)
    assert_equal :unsupported, confirm(mcp_modern_context(@user, capabilities: {})), "no elicitation declared"
    assert_equal :unsupported, confirm(mcp_modern_context(@user, capabilities: { elicitation: { url: {} } })),
                 "URL elicitation only"
  end

  test "asks with the message and one boolean confirm field" do
    result = question

    assert_kind_of MCP::Server::InputRequiredResult, result
    request = result.input_requests.fetch(McpTools::Confirmation::KEY)
    assert_equal "elicitation/create", request[:method]
    assert_equal "form", request.dig(:params, :mode)
    assert_equal MESSAGE, request.dig(:params, :message)
    assert_equal "boolean", request.dig(:params, :requestedSchema, :properties, :confirm, :type)
    assert_equal [ "confirm" ], request.dig(:params, :requestedSchema, :required)
  end

  test "a bare elicitation capability means form" do
    assert_kind_of MCP::Server::InputRequiredResult,
                   confirm(mcp_modern_context(@user, capabilities: { "elicitation" => {} }))
  end

  test "accept with the box checked" do
    assert_equal :accept, answer(mcp_confirmation("accept"))
    assert_equal :accept, answer({ "confirm" => { "action" => "accept", "content" => { "confirm" => true } } }),
                 "string keys"
  end

  test "decline: the form accepted with the box clear, or declined" do
    assert_equal :decline, answer(mcp_confirmation("accept", confirm: false))
    assert_equal :decline, answer(mcp_confirmation("decline"))
  end

  test "cancel: cancelled, missing or not understood" do
    assert_equal :cancel, answer(mcp_confirmation("cancel"))
    assert_equal :cancel, answer(nil)
    assert_equal :cancel, answer({ McpTools::Confirmation::KEY => { action: "maybe" } })
    [ "accept", [ 1 ], { action: "accept", content: "yes" }, { action: "accept" } ].each do |response|
      assert_equal :cancel, answer({ McpTools::Confirmation::KEY => response }), response.inspect
    end
    assert_equal :cancel, answer("accept"), "inputResponses that are not an object"
  end

  test "an answer without a state asks again, because the person did not see this question" do
    assert_kind_of MCP::Server::InputRequiredResult, answer(mcp_confirmation("accept"), state: nil)
  end

  test "a state of another user, another message or a bad form asks again" do
    real = JSON.parse(question.request_state)
    other_user = JSON.generate(real.merge("u" => create_test_user(access_level: :trusted).id))
    other_message = JSON.generate(real.merge("d" => McpTools::Confirmation.digest("Something else", nil)))

    assert_equal :accept, answer(mcp_confirmation("accept"), state: JSON.generate(real))
    [ other_user, other_message, "not json", "[]", 42 ].each do |state|
      assert_kind_of MCP::Server::InputRequiredResult, answer(mcp_confirmation("accept"), state: state), state.inspect
    end
  end

  test "a changed version asks again, so one answer cannot make the change twice" do
    state = question(version: 0).request_state

    assert_equal :accept, answer(mcp_confirmation("accept"), state: state, version: 0)
    assert_kind_of MCP::Server::InputRequiredResult, answer(mcp_confirmation("accept"), state: state, version: 1)
  end
end

# The request state on the wire: the SDK seals it (McpTools::Server
# .request_state_security), and a state that is changed, expired, or of
# another user is refused before the tool runs.
class McpTools::ConfirmationWireTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user(access_level: :trusted)
    Flipper.enable(McpTools::Scopes::STAFF_FLAG)
    @item = Phish::Domain.create!(domain: "wire-#{SecureRandom.hex(3)}.com",
                                  verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))
    @arguments = { item_id: @item.public_id, scam_category: Scam::CATEGORIES.first }
  end

  def call(user: @user, input_responses: nil, request_state: nil)
    meta = { "io.modelcontextprotocol/protocolVersion" => "2026-07-28",
             "io.modelcontextprotocol/clientCapabilities" => { elicitation: { form: {} } } }
    params = { name: "pd_classify_review", arguments: @arguments, _meta: meta }
    params[:inputResponses] = input_responses if input_responses
    params[:requestState] = request_state if request_state
    server = McpTools::Server.build(user: user, application: nil, scopes: McpTools::Scopes::NAMES)
    server.handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: params })
  end

  def sealed_state
    result = call[:result]
    assert_equal "input_required", result[:resultType]
    result[:requestState]
  end

  test "the state is sealed, and the answer with it makes the change" do
    state = sealed_state

    assert_not_includes state, @user.id
    result = call(input_responses: mcp_confirmation("accept"), request_state: state)[:result]

    assert_equal true, result.dig(:structuredContent, :changed)
    assert @item.classified_by?(@user)
  end

  test "a changed state is refused" do
    state = sealed_state
    tampered = state[0..-3] + (state[-2] == "A" ? "B" : "A") + state[-1]

    error = call(input_responses: mcp_confirmation("accept"), request_state: tampered)[:error]

    assert_equal(-32_602, error[:code])
    assert_not @item.classified_by?(@user)
  end

  test "an expired state is refused" do
    state = sealed_state

    travel 11.minutes do
      error = call(input_responses: mcp_confirmation("accept"), request_state: state)[:error]
      assert_equal(-32_602, error[:code])
    end
    assert_not @item.classified_by?(@user)
  end

  test "the state of another user is refused" do
    state = sealed_state
    other = create_test_user(access_level: :trusted)

    error = call(user: other, input_responses: mcp_confirmation("accept"), request_state: state)[:error]

    assert_equal(-32_602, error[:code])
    assert_not @item.classified_by?(other)
  end
end
