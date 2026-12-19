# frozen_string_literal: true

# Gives every existing case a token, then adds the unique index without
# blocking writes. The tokens match Report::Case.generate_public_token.
class BackfillAndIndexReportCasePublicTokens < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up
    # One UPDATE of a small table, outside a transaction, touching only rows
    # without a token.
    safety_assured do
      execute <<~SQL.squish
        UPDATE report_cases
        SET public_token = encode(gen_random_bytes(16), 'hex')
        WHERE public_token IS NULL
      SQL
    end

    add_index :report_cases, :public_token, unique: true, algorithm: :concurrently, if_not_exists: true
  end

  def down
    remove_index :report_cases, :public_token, algorithm: :concurrently, if_exists: true
  end
end
