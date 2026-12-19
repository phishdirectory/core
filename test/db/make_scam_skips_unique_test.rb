# frozen_string_literal: true

require "test_helper"
require Rails.root.join("db/migrate/20261220010000_make_scam_skips_unique")

# The index change runs concurrently, which cannot run in a test transaction,
# so this test covers the clean-up that runs before it.
class MakeScamSkipsUniqueTest < ActiveSupport::TestCase
  test "keeps only the newest skip row of each person and item" do
    connection = ActiveRecord::Base.connection
    connection.remove_index :scam_skips, name: "index_scam_skips_unique_per_user"

    user = create_test_user(access_level: :trusted)
    other_user = create_test_user(access_level: :trusted)
    item = Phish::Domain.create!(domain: "dup-#{SecureRandom.hex(3)}.com")
    old = Scam::Skip.create!(user: user, classifiable: item, updated_at: 2.hours.ago)
    newest = Scam::Skip.create!(user: user, classifiable: item, updated_at: 1.hour.ago)
    other = Scam::Skip.create!(user: other_user, classifiable: item, updated_at: 3.hours.ago)

    ActiveRecord::Migration.suppress_messages { MakeScamSkipsUnique.new.remove_duplicates }

    assert_not Scam::Skip.exists?(old.id)
    assert Scam::Skip.exists?(newest.id)
    assert Scam::Skip.exists?(other.id), "another person's skip stays"
  end
end
