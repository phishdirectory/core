# frozen_string_literal: true

require "test_helper"

class McpTools::EscalateCaseTest < ActiveSupport::TestCase
  include ActionMailer::TestHelper
  setup do
    @admin = create_test_user(access_level: :admin)
    @case = create_test_report_case
  end

  def escalate(user: @admin, scopes: %w[check cases], **arguments)
    mcp_confirmed_call(McpTools::EscalateCase, user: user, scopes: scopes, **{ case_id: @case.public_id }.merge(arguments))
  end

  test "is an open world write that is not destructive" do
    annotations = McpTools::EscalateCase.annotations_value

    assert_not annotations.read_only_hint
    assert_not annotations.destructive_hint
    assert annotations.open_world_hint
  end

  test "asks first, then escalates the case, emails the team and records the admin" do
    question = McpTools::EscalateCase.call(server_context: mcp_modern_context(@admin), case_id: @case.public_id)
    assert_kind_of MCP::Server::InputRequiredResult, question
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert_includes message, @case.case_number
    assert_includes message, @case.reportable.domain
    assert @case.reload.pending?, "the question changes nothing"

    result = nil
    assert_enqueued_email_with Report::TeamNotificationMailer, :case_escalated,
                               params: { case: @case, reason: "Manual escalation by #{@admin.pd_id}" } do
      result = escalate
    end

    assert_not result.error?, mcp_text(result)
    assert_equal({ case_id: @case.public_id, status: "escalated", changed: true, not_changed: nil },
                 result.structured_content)
    assert @case.reload.escalated?
    assert_equal @admin.pd_id, @case.versions.last.whodunnit
  end

  test "finds the case by its case number" do
    result = escalate(case_id: @case.case_number)

    assert_not result.error?, mcp_text(result)
    assert @case.reload.escalated?
  end

  test "a resolved case cannot be escalated" do
    @case.update_columns(status: "resolved")

    assert_no_enqueued_emails do
      result = escalate
      assert result.error?
      assert_includes mcp_text(result), "its status is resolved"
    end
  end

  test "a replayed answer after the escalation sends no second email" do
    question = McpTools::EscalateCase.call(server_context: mcp_modern_context(@admin), case_id: @case.public_id)
    context = -> { mcp_modern_context(@admin, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }
    McpTools::EscalateCase.call(server_context: context.call, case_id: @case.public_id)

    assert_no_enqueued_emails do
      result = McpTools::EscalateCase.call(server_context: context.call, case_id: @case.public_id)
      assert result.error?, "the case is escalated now, so the guard stops the replay"
    end
  end

  test "a decline changes nothing" do
    result = escalate(answer: mcp_confirmation("decline"))

    assert_equal({ case_id: @case.public_id, status: "pending", changed: false, not_changed: "declined" },
                 result.structured_content)
    assert @case.reload.pending?
  end

  test "a client that cannot confirm gets the admin page of the case" do
    result = mcp_call(McpTools::EscalateCase, user: @admin, scopes: %w[check cases], case_id: @case.public_id)

    assert result.error?
    assert_includes mcp_text(result), "This client cannot ask you to confirm changes."
    assert_includes mcp_text(result), "/admin/report/cases/#{@case.public_id}"
    assert @case.reload.pending?
  end

  test "an unknown case is not found" do
    result = escalate(case_id: "rpc_doesnotexist")

    assert result.error?
    assert_includes mcp_text(result), "not found"
  end

  test "the scope is missing" do
    result = escalate(scopes: %w[check review])

    assert result.error?
    assert_includes mcp_text(result), "Report cases"
  end

  test "the account level is too low" do
    result = escalate(user: create_test_user(access_level: :trusted))

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end
end
