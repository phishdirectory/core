# frozen_string_literal: true

# The token in the address of a case's public evidence page.
#
# db/schema.rb has listed this column and its index since #87, which dumped
# them from a database that had run an unmerged branch. A database loaded from
# the schema has them already, so both migrations skip what exists.
class AddPublicTokenToReportCases < ActiveRecord::Migration[8.1]
  def change
    add_column :report_cases, :public_token, :string, if_not_exists: true
  end
end
