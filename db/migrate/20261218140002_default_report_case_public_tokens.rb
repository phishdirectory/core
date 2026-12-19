# frozen_string_literal: true

# Any insert gets a token from the database, so a case written by code that
# predates the token, during a rolling deploy, still has one. The rows written
# between the first backfill and this default get theirs here. The check
# constraint is validated in ValidateReportCasePublicTokenNotNull.
class DefaultReportCasePublicTokens < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up
    change_column_default :report_cases, :public_token, -> { "encode(gen_random_bytes(16), 'hex')" }

    safety_assured do
      execute <<~SQL.squish
        UPDATE report_cases
        SET public_token = encode(gen_random_bytes(16), 'hex')
        WHERE public_token IS NULL
      SQL
    end

    add_check_constraint :report_cases, "public_token IS NOT NULL",
                         name: "report_cases_public_token_null", validate: false, if_not_exists: true
  end

  def down
    remove_check_constraint :report_cases, name: "report_cases_public_token_null", if_exists: true
    change_column_default :report_cases, :public_token, nil
  end
end
