# frozen_string_literal: true

# PhishingFeedJob posts new phishing verdicts to Discord once each.
# feed_posted_at records that the post happened. The partial index holds only
# the phishing verdicts that wait for a post, so it stays small.
class AddFeedPostedAtToVerdicts < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_column :verdicts, :feed_posted_at, :datetime

    add_index :verdicts, :updated_at,
              name: "index_verdicts_awaiting_feed_post",
              where: "classification = 'phishing' AND feed_posted_at IS NULL",
              algorithm: :concurrently
  end
end
