# frozen_string_literal: true

# Validating the constraint scans the table without blocking writes. Postgres
# then uses it to set NOT NULL without a second scan, and it is not needed.
class ValidateReportCasePublicTokenNotNull < ActiveRecord::Migration[8.1]
  def up
    validate_check_constraint :report_cases, name: "report_cases_public_token_null"
    change_column_null :report_cases, :public_token, false
    remove_check_constraint :report_cases, name: "report_cases_public_token_null"
  end

  def down
    add_check_constraint :report_cases, "public_token IS NOT NULL", name: "report_cases_public_token_null", validate: false
    change_column_null :report_cases, :public_token, true
  end
end
