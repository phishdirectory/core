# frozen_string_literal: true

class ValidateReportCaseEmailsDisputeForeignKey < ActiveRecord::Migration[8.1]
  def change
    validate_foreign_key :report_case_emails, :report_case_disputes
  end
end
