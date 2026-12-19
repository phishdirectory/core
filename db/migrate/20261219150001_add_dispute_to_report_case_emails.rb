# frozen_string_literal: true

class AddDisputeToReportCaseEmails < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_reference :report_case_emails, :dispute, type: :uuid, index: { algorithm: :concurrently }
    add_foreign_key :report_case_emails, :report_case_disputes, column: :dispute_id, validate: false
  end
end
