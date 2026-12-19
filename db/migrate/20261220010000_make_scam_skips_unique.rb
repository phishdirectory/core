# frozen_string_literal: true

# One skip row for a person and an item. Two skips at the same moment could
# insert two rows, and the review queue then read either one. This keeps the
# newest row of each group and replaces the index with a unique one.
class MakeScamSkipsUnique < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  COLUMNS = %i[user_id classifiable_type classifiable_id].freeze

  def up
    remove_duplicates
    add_index :scam_skips, COLUMNS, unique: true, name: "index_scam_skips_unique_per_user", algorithm: :concurrently
    remove_index :scam_skips, name: "index_scam_skips_on_user_and_classifiable", algorithm: :concurrently
  end

  def down
    add_index :scam_skips, COLUMNS, name: "index_scam_skips_on_user_and_classifiable", algorithm: :concurrently
    remove_index :scam_skips, name: "index_scam_skips_unique_per_user", algorithm: :concurrently
  end

  # Keeps the newest row of each person and item.
  def remove_duplicates
    safety_assured do
      execute <<~SQL
        DELETE FROM scam_skips
        WHERE id IN (
          SELECT id FROM (
            SELECT id, ROW_NUMBER() OVER (
              PARTITION BY user_id, classifiable_type, classifiable_id
              ORDER BY updated_at DESC, id DESC
            ) AS position
            FROM scam_skips
          ) ranked
          WHERE position > 1
        )
      SQL
    end
  end
end
