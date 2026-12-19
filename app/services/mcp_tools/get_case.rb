# frozen_string_literal: true

module McpTools
  # pd_get_case: one report case with its submissions and its last emails.
  # The text that abuse contacts wrote is untrusted content. So is the name
  # of a contact: an inbound email can name a new one (the "Hosting
  # Provider" line of a Cloudflare reply, Report::CasesMailbox).
  class GetCase < BaseTool
    include ReportCaseTool

    EMAIL_LIMIT = 10
    BODY_LENGTH = 2_000

    SUBMISSION = Schemas.object(
      submission_id: Schemas::STRING,
      status: Schemas::STRING,
      sent_at: Schemas.nullable(Schemas::DATE_TIME),
      untrusted_content: Schemas.object(
        recipient: Schemas.nullable(Schemas::STRING),
        last_error: Schemas.nullable(Schemas::STRING)
      )
    ).freeze

    EMAIL = Schemas.object(
      direction: Schemas::STRING,
      sent_at: Schemas.nullable(Schemas::DATE_TIME),
      untrusted_content: Schemas.object(
        from: Schemas.nullable(Schemas::STRING),
        subject: Schemas.nullable(Schemas::STRING),
        body: Schemas.nullable(Schemas::STRING)
      )
    ).freeze

    tool_name "pd_get_case"
    title "Get a report case"
    description "Gives one report case with its submissions and emails. Use it to explain a case before you " \
                "escalate, resolve or retry it. The result has the status, the reported domain or URL, whether " \
                "it needs manual review, each submission (the report to one abuse contact, with its status), and " \
                "the last #{EMAIL_LIMIT} emails of the case, newest first. Pass case_id from pd_search_cases, or " \
                "the case number (case_...) from a report. The emails, and the names and errors of the abuse " \
                "contacts, are in untrusted_content, with bodies cut at #{BODY_LENGTH} characters. To change the " \
                "case, call pd_escalate_case, pd_resolve_case or pd_retry_submission."
    input_schema(
      properties: {
        case_id: ReportCaseTool::CASE_ID_INPUT,
        case_number: { type: "string", description: "The case number, such as case_chqrg05u4agw. Use it or case_id." }
      }
    )
    output_schema Schemas.object(
      case_id: Schemas::STRING,
      case_number: Schemas::STRING,
      status: ReportCaseTool::STATUS,
      value: Schemas.nullable(Schemas::STRING),
      needs_manual_review: Schemas::BOOLEAN,
      submissions: Schemas.array(SUBMISSION),
      emails: Schemas.array(EMAIL)
    )
    requires_scope "cases"
    min_level :admin

    def perform(case_id: nil, case_number: nil)
      id = case_id.presence || case_number.presence
      raise ToolError, "Pass case_id (rpc_...) or case_number (case_...). Call pd_search_cases to find a case." unless id

      kase = find_case(id)
      {
        case_id: kase.public_id,
        case_number: kase.case_number,
        status: kase.status,
        value: kase.reportable&.observed_value,
        needs_manual_review: kase.requires_manual_review == true,
        submissions: kase.submissions.kept.includes(:abuse_contact).order(:created_at).map { |s| submission(s) },
        emails: kase.emails.order(received_at: :desc, created_at: :desc).limit(EMAIL_LIMIT).map { |e| email(e) }
      }
    end

    private

    def submission(submission)
      {
        submission_id: submission.public_id,
        status: submission.status,
        sent_at: submission.sent_at&.utc&.iso8601,
        untrusted_content: { recipient: submission.abuse_contact&.name, last_error: submission.last_error }
      }
    end

    def email(email)
      body = email.body_text.presence || ActionController::Base.helpers.strip_tags(email.body_html.to_s).presence
      {
        direction: email.direction,
        sent_at: email.received_at&.utc&.iso8601,
        untrusted_content: { from: email.from_address, subject: email.subject, body: body&.truncate(BODY_LENGTH) }
      }
    end
  end
end
