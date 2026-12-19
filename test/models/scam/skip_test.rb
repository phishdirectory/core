# frozen_string_literal: true

require "test_helper"

class Scam::SkipTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user(access_level: :trusted)
    @item = Phish::Domain.create!(domain: "skip-#{SecureRandom.hex(3)}.com",
                                  verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))
  end

  test "the database keeps one skip row for a person and an item" do
    Scam::Skip.create!(user: @user, classifiable: @item)

    assert_raises(ActiveRecord::RecordNotUnique) { Scam::Skip.create!(user: @user, classifiable: @item) }
  end

  test "a second skip moves the one row to the back of the queue" do
    other = Scam::Skip.create!(user: @user, classifiable: @item, updated_at: 1.hour.ago)

    Scam::Skip.record!(user: @user, classifiable: @item)

    assert_equal 1, Scam::Skip.where(user: @user, classifiable: @item).count
    assert_operator other.reload.updated_at, :>, 1.minute.ago
  end
end
