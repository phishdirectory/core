# frozen_string_literal: true

module Report
  # Renders the PDF for a case no abuse contact matched, and sends it to the
  # team to report by hand.
  class GeneratePdfJob < ApplicationJob
    queue_as QUEUE_MAINTENANCE

    def perform(case_id)
      report_case = Report::Case.find_by(id: case_id)
      return unless report_case&.requires_manual_review?

      result = Report::PdfGeneratorService.new(report_case).generate!
      reason = "No abuse contacts found for domain"
      reason = "No abuse contacts found (PDF generation failed: #{result[:error]})" unless result[:success]

      Report::TeamNotificationMailer.with(case: report_case, reason: reason).manual_review_required.deliver_later
    end
  end
end
