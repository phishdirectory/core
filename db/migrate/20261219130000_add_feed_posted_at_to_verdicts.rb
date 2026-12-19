# frozen_string_literal: true

# PhishingFeedJob posts new phishing verdicts to Discord once each.
# feed_posted_at records that the post happened. The partial index holds only
# the phishing verdicts that wait for a post, so it stays small.
#
# The phishing verdicts that exist now are not new. A recheck moves their
# updated_at, which would put them in the feed, so they are marked as posted.
class AddFeedPostedAtToVerdicts < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  BATCH_SIZE = 10_000

  class MigrationVerdict < ActiveRecord::Base
    self.table_name = "verdicts"
  end

  def up
    add_column :verdicts, :feed_posted_at, :datetime

    backfill_posted_at

    add_index :verdicts, :updated_at,
              name: "index_verdicts_awaiting_feed_post",
              where: "classification = 'phishing' AND feed_posted_at IS NULL",
              algorithm: :concurrently
  end

  def down
    remove_index :verdicts, name: "index_verdicts_awaiting_feed_post", algorithm: :concurrently
    remove_column :verdicts, :feed_posted_at
  end

  def backfill_posted_at(batch_size: BATCH_SIZE)
    MigrationVerdict.reset_column_information
    MigrationVerdict.where(classification: "phishing", feed_posted_at: nil).in_batches(of: batch_size) do |batch|
      batch.update_all("feed_posted_at = updated_at")
    end
  end
end
