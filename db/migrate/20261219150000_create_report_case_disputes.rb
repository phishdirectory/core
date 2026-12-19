# frozen_string_literal: true

class CreateReportCaseDisputes < ActiveRecord::Migration[8.1]
  def change
    create_table :report_case_disputes, id: :uuid do |t|
      t.references :case, type: :uuid, null: false, foreign_key: { to_table: :report_cases }
      t.string :from_address, null: false
      # SPF passed for the sender's domain. Only a verified sender is emailed.
      t.boolean :sender_verified, null: false, default: false
      t.string :status, null: false, default: "under_review"
      t.references :resolved_by, type: :uuid, foreign_key: { to_table: :users }
      t.datetime :resolved_at
      t.text :resolution_note
      t.timestamps
    end

    # One review at a time for each sender on a case: a second email from the
    # same sender joins the open review.
    add_index :report_case_disputes, [ :case_id, :from_address ],
              unique: true, where: "status = 'under_review'",
              name: "index_report_case_disputes_one_open_per_sender"
    add_index :report_case_disputes, :status
  end
end
