# frozen_string_literal: true

module Report
  # Opens a report case for a domain or URL that was found to be phishing.
  # Report::CaseCreationService decides whether the verdict qualifies.
  class CreateCaseJob < ApplicationJob
    queue_as QUEUE_REPORTS

    def perform(reportable_type, reportable_id)
      reportable = reportable_type.constantize.find_by(id: reportable_id)
      return unless reportable

      creator = Report::CaseCreationService.new(reportable, reportable.verdict)

      if (report_case = creator.create_case!)
        logger.info("[Report::CreateCaseJob] Created case #{report_case.case_number}")
      else
        logger.info("[Report::CreateCaseJob] No case for #{reportable_type}##{reportable_id}: #{creator.decline_reason}")
      end
    end
  end
end
