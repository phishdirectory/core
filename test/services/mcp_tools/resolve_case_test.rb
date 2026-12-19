# frozen_string_literal: true

require "test_helper"

class McpTools::ResolveCaseTest < ActiveSupport::TestCase
  setup do
    @admin = create_test_user(access_level: :admin)
    @case = create_test_report_case
    @case.update_columns(status: "awaiting_response")
  end

  def resolve(user: @admin, scopes: %w[check cases], **arguments)
    mcp_confirmed_call(McpTools::ResolveCase, user: user, scopes: scopes, **{ case_id: @case.public_id }.merge(arguments))
  end

  test "is a closed world write" do
    annotations = McpTools::ResolveCase.annotations_value

    assert_not annotations.read_only_hint
    assert_not annotations.destructive_hint
    assert_not annotations.open_world_hint
  end

  test "asks first, then resolves the case and records the admin" do
    question = McpTools::ResolveCase.call(server_context: mcp_modern_context(@admin), case_id: @case.public_id)
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert_includes message, @case.case_number
    assert @case.reload.awaiting_response?

    result = resolve

    assert_not result.error?, mcp_text(result)
    assert_equal({ case_id: @case.public_id, status: "resolved", changed: true, not_changed: nil },
                 result.structured_content)
    assert @case.reload.resolved?
    assert @case.resolved_at
    assert_equal @admin.pd_id, @case.versions.last.whodunnit
  end

  test "a replayed answer after the change does nothing" do
    question = McpTools::ResolveCase.call(server_context: mcp_modern_context(@admin), case_id: @case.public_id)
    context = -> { mcp_modern_context(@admin, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }
    first = McpTools::ResolveCase.call(server_context: context.call, case_id: @case.public_id)
    assert_not first.error?, mcp_text(first)
    versions = @case.versions.count

    result = McpTools::ResolveCase.call(server_context: context.call, case_id: @case.public_id)

    assert result.error?
    assert_includes mcp_text(result), "its status is resolved"
    assert_equal versions, @case.versions.count
  end

  test "the question cuts a long reported value and keeps the case number" do
    @case.reportable.update_columns(domain: "#{"a" * 2_000}.com")

    question = McpTools::ResolveCase.call(server_context: mcp_modern_context(@admin), case_id: @case.public_id)
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)

    assert_includes message, @case.case_number
    assert_operator message.length, :<, 200
  end

  test "a case that the state machine does not let resolve gets its status" do
    @case.update_columns(status: "pending")

    result = resolve

    assert result.error?
    assert_includes mcp_text(result), "its status is pending"
    assert @case.reload.pending?
  end

  test "a cancel changes nothing" do
    result = resolve(answer: mcp_confirmation("cancel"))

    assert_equal "cancelled", result.structured_content[:not_changed]
    assert @case.reload.awaiting_response?
  end

  test "a client that cannot confirm gets the admin page of the case" do
    result = mcp_call(McpTools::ResolveCase, user: @admin, scopes: %w[check cases], case_id: @case.public_id)

    assert result.error?
    assert_includes mcp_text(result), "/admin/report/cases/#{@case.public_id}"
  end

  test "the scope is missing" do
    result = resolve(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Report cases"
  end

  test "the account level is too low" do
    result = resolve(user: create_test_user(access_level: :trusted))

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end
end
