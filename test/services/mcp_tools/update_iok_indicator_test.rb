# frozen_string_literal: true

require "test_helper"

class McpTools::UpdateIokIndicatorTest < ActiveSupport::TestCase
  DETECTION = { "marker" => { "html|contains" => "kit-marker" }, "condition" => "marker" }.freeze

  setup do
    @admin = create_test_user(access_level: :admin)
    @indicator = Iok::Indicator.create!(slug: "webflow-site", title: "Webflow website", detection: DETECTION,
                                        content_digest: "d1")
  end

  def update(user: @admin, scopes: %w[check iok], **arguments)
    mcp_confirmed_call(McpTools::UpdateIokIndicator, user: user, scopes: scopes,
                       **{ indicator_id: @indicator.public_id }.merge(arguments))
  end

  test "is a write that is not destructive" do
    assert_not McpTools::UpdateIokIndicator.annotations_value.read_only_hint
    assert_not McpTools::UpdateIokIndicator.annotations_value.destructive_hint
  end

  test "asks first, then turns the rule off and records the admin in the version" do
    question = McpTools::UpdateIokIndicator.call(server_context: mcp_modern_context(@admin),
                                                 indicator_id: @indicator.public_id, enabled: false)
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert_includes message, "webflow-site"
    assert_includes message, "turn it off"
    assert @indicator.reload.enabled?

    result = update(enabled: false)

    assert_not result.error?, mcp_text(result)
    data = result.structured_content
    assert_equal @indicator.public_id, data[:indicator_id]
    assert_equal false, data[:enabled]
    assert_equal true, data[:changed]
    assert_nil data[:not_changed]
    assert_not @indicator.reload.enabled?
    version = @indicator.versions.sole
    assert_equal @admin.pd_id, version.whodunnit
  end

  test "sets and clears the severity override" do
    result = update(severity_override: "informational")
    assert_not result.error?, mcp_text(result)
    assert_equal "informational", @indicator.reload.severity_override
    assert_equal "informational", result.structured_content[:effective_severity]

    result = update(severity_override: nil)
    assert_not result.error?, mcp_text(result)
    assert_nil @indicator.reload.severity_override
    assert_equal 2, @indicator.versions.count
  end

  test "needs a change" do
    result = update
    assert result.error?
    assert_includes mcp_text(result), "enabled"

    result = update(enabled: true)
    assert result.error?
    assert_includes mcp_text(result), "already"
  end

  test "an unknown severity is a tool error" do
    result = update(severity_override: "dangerous")

    assert result.error?
    assert_includes mcp_text(result), "malicious"
    assert_nil @indicator.reload.severity_override
  end

  test "a replayed answer after the change does nothing" do
    question = McpTools::UpdateIokIndicator.call(server_context: mcp_modern_context(@admin),
                                                 indicator_id: @indicator.public_id, enabled: false)
    context = -> { mcp_modern_context(@admin, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }
    McpTools::UpdateIokIndicator.call(server_context: context.call, indicator_id: @indicator.public_id, enabled: false)

    result = McpTools::UpdateIokIndicator.call(server_context: context.call, indicator_id: @indicator.public_id,
                                               enabled: false)

    assert result.error?
    assert_equal 1, @indicator.versions.count
  end

  test "a replayed answer after another admin undid the change does nothing" do
    question = McpTools::UpdateIokIndicator.call(server_context: mcp_modern_context(@admin),
                                                 indicator_id: @indicator.public_id, enabled: false)
    context = -> { mcp_modern_context(@admin, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }
    McpTools::UpdateIokIndicator.call(server_context: context.call, indicator_id: @indicator.public_id, enabled: false)
    @indicator.reload.update!(enabled: true)

    result = McpTools::UpdateIokIndicator.call(server_context: context.call, indicator_id: @indicator.public_id,
                                               enabled: false)

    assert_kind_of MCP::Server::InputRequiredResult, result, "the person must confirm again"
    assert @indicator.reload.enabled?
    assert_equal 2, @indicator.versions.count
  end

  test "a decline changes nothing" do
    result = update(enabled: false, answer: mcp_confirmation("decline"))

    assert_equal "declined", result.structured_content[:not_changed]
    assert_equal false, result.structured_content[:changed]
    assert @indicator.reload.enabled?
  end

  test "a client that cannot confirm gets the admin page of the indicator" do
    result = mcp_call(McpTools::UpdateIokIndicator, user: @admin, scopes: %w[check iok],
                                                    indicator_id: @indicator.public_id, enabled: false)

    assert result.error?
    assert_includes mcp_text(result), "/admin/iok_indicators/#{@indicator.public_id}"
    assert @indicator.reload.enabled?
  end

  test "an unknown or discarded indicator is not found" do
    other = Iok::Indicator.create!(slug: "gone", title: "Gone", detection: DETECTION, content_digest: "d2")
    other.discard!

    [ "iok_doesnotexist", other.public_id ].each do |id|
      result = update(indicator_id: id, enabled: false)
      assert result.error?, id
      assert_includes mcp_text(result), "not found", id
    end
  end

  test "the scope is missing" do
    result = update(enabled: false, scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "IOK indicators"
  end

  test "the account level is too low" do
    result = update(enabled: false, user: create_test_user(access_level: :trusted))

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end
end
