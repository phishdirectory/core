# frozen_string_literal: true

require "test_helper"

class McpTools::RetrySubmissionTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper
  setup do
    @admin = create_test_user(access_level: :admin)
    @case = create_test_report_case
    @submission = create_test_submission(@case, create_test_abuse_contact)
    @submission.update_columns(status: "failed", attempts: 3, last_error: "boom")
  end

  def arguments = { case_id: @case.public_id, submission_id: @submission.public_id }

  def retry_it(user: @admin, scopes: %w[check cases], **more)
    mcp_confirmed_call(McpTools::RetrySubmission, user: user, scopes: scopes, **arguments.merge(more))
  end

  test "is an open world write" do
    assert McpTools::RetrySubmission.annotations_value.open_world_hint
    assert_not McpTools::RetrySubmission.annotations_value.destructive_hint
  end

  test "asks first, then queues the report again and records the admin" do
    question = McpTools::RetrySubmission.call(server_context: mcp_modern_context(@admin), **arguments)
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert_includes message, @submission.abuse_contact.name
    assert_includes message, @case.case_number

    result = nil
    assert_enqueued_with(job: Report::SubmitReportJob, args: [ @submission.id ]) do
      result = retry_it
    end

    assert_not result.error?, mcp_text(result)
    assert_equal @case.public_id, result.structured_content[:case_id]
    assert_equal true, result.structured_content[:changed]
    assert_equal "pending", result.structured_content[:submission_status]
    assert @submission.reload.pending?
    assert_equal @admin.pd_id, @submission.versions.last.whodunnit
  end

  test "a replayed answer after the retry ran queues no second job" do
    question = McpTools::RetrySubmission.call(server_context: mcp_modern_context(@admin), **arguments)
    context = -> { mcp_modern_context(@admin, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }
    McpTools::RetrySubmission.call(server_context: context.call, **arguments)

    assert_no_enqueued_jobs(only: Report::SubmitReportJob) do
      result = McpTools::RetrySubmission.call(server_context: context.call, **arguments)
      assert result.error?
      assert_includes mcp_text(result), "its status is pending"
    end
  end

  test "a replayed answer after the submission failed again queues no second job" do
    question = McpTools::RetrySubmission.call(server_context: mcp_modern_context(@admin), **arguments)
    context = -> { mcp_modern_context(@admin, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }
    McpTools::RetrySubmission.call(server_context: context.call, **arguments)
    # The vendor fails again: the status is failed, as it was when the
    # person saw the question.
    submission = @submission.reload
    submission.update!(attempts: submission.max_attempts, last_error: "boom again")
    submission.fail!
    assert submission.reload.failed?

    assert_no_enqueued_jobs(only: Report::SubmitReportJob) do
      result = McpTools::RetrySubmission.call(server_context: context.call, **arguments)
      assert_kind_of MCP::Server::InputRequiredResult, result, "the person must confirm again"
    end
    assert @submission.reload.failed?
  end

  test "the question cuts a long name of the abuse contact" do
    @submission.abuse_contact.update_columns(name: "Host #{"x" * 2_000}")

    question = McpTools::RetrySubmission.call(server_context: mcp_modern_context(@admin), **arguments)
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)

    assert_includes message, @case.case_number
    assert_operator message.length, :<, 250
  end

  test "a submission that has not failed cannot be retried" do
    @submission.update_columns(status: "sent")

    assert_no_enqueued_jobs(only: Report::SubmitReportJob) do
      result = retry_it
      assert result.error?
      assert_includes mcp_text(result), "its status is sent"
    end
  end

  test "a submission of another case is not found" do
    other = create_test_submission(create_test_report_case, create_test_abuse_contact)

    result = retry_it(submission_id: other.public_id)

    assert result.error?
    assert_includes mcp_text(result), "not found"
  end

  test "a client that cannot confirm gets the admin page of the case" do
    result = mcp_call(McpTools::RetrySubmission, user: @admin, scopes: %w[check cases], **arguments)

    assert result.error?
    assert_includes mcp_text(result), "/admin/report/cases/#{@case.public_id}"
    assert @submission.reload.failed?
  end

  test "the scope is missing" do
    result = retry_it(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Report cases"
  end

  test "the account level is too low" do
    result = retry_it(user: create_test_user(access_level: :trusted))

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end
end
