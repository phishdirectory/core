# frozen_string_literal: true

module Report
  # Sends a report to an abuse mailbox and keeps a copy on the case.
  class EmailSubmissionService < DeliveryService
    def deliver
      mail = Report::AbuseReportMailer.with(submission: submission).abuse_report
      mail.deliver_now

      Report::CaseEmail.create_from_outbound!(case_record: report_case, submission: submission, mail: mail)
      log_info("Sent report to #{abuse_contact.email} for case #{report_case.case_number}")

      :sent
    end
  end
end
