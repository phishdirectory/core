# frozen_string_literal: true

module Report
  # Starts a new case by queuing the submissions that have nothing to wait for.
  class ProcessCaseJob < ApplicationJob
    queue_as QUEUE_DEFAULT

    def perform(case_id)
      report_case = Report::Case.find_by(id: case_id)
      return unless report_case&.pending?

      report_case.start_submitting!

      report_case.submissions.ready_to_send.by_priority.find_each do |submission|
        Report::SubmitReportJob.perform_later(submission.id)
      end
    end
  end
end
