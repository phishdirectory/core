# frozen_string_literal: true

module McpTools
  # pd_retry_submission: sends a failed abuse report of a case again
  # (Report::Case#retry_submission_by!), after the person confirms.
  class RetrySubmission < BaseWriteTool
    include ReportCaseTool

    tool_name "pd_retry_submission"
    title "Retry a submission"
    description "Sends a failed submission of a report case again: the abuse report to one outside abuse " \
                "contact goes back in the queue. It works only on a submission with the status failed. Get " \
                "case_id and submission_id from pd_get_case. Before the change, the client asks the person to " \
                "confirm; a client that cannot ask gets the admin page of the case."
    input_schema(
      properties: {
        case_id: ReportCaseTool::CASE_ID_INPUT,
        submission_id: { type: "string", description: "The submission_id of a pd_get_case result (rsb_...)." }
      },
      required: %w[case_id submission_id]
    )
    output_schema ReportCaseTool::CHANGE_RESULT.merge(
      properties: ReportCaseTool::CHANGE_RESULT[:properties].merge(
        submission_id: Schemas::STRING,
        submission_status: Schemas::STRING
      ),
      required: ReportCaseTool::CHANGE_RESULT[:required] + %w[submission_id submission_status]
    )
    write_hints(open_world: true)
    requires_scope "cases"
    min_level :admin

    def perform(case_id:, submission_id:)
      kase = find_case(case_id)
      submission = find_submission(kase, submission_id)
      refuse!(submission) unless submission.may_retry_submission?

      with_confirmation("Send the report of case #{case_label(kase)} to #{label_value(submission.abuse_contact&.name)} again?",
                        unchanged: -> { result(kase, submission) },
                        version: updated_version(submission), target: kase) do
        refuse!(submission.reload) unless kase.retry_submission_by!(submission.public_id)
        change_result(kase).merge(result(kase, submission.reload))
      end
    end

    def refusal_url(kase) = case_page_url(kase)

    private

    def find_submission(kase, submission_id)
      kase.submissions.kept.find_by_public_id(submission_id.to_s.strip) ||
        raise(ToolError.new("Submission #{submission_id} of case #{kase.case_number} not found. Use a " \
                            "submission_id from pd_get_case of this case.", code: "not_found"))
    end

    def refuse!(submission)
      raise ToolError, "Submission #{submission.public_id} cannot be retried: its status is #{submission.status}. " \
                       "Only a failed submission can be sent again."
    end

    def result(kase, submission)
      { case_id: kase.public_id, status: kase.status, submission_id: submission.public_id,
        submission_status: submission.status }
    end
  end
end
