# frozen_string_literal: true

require "test_helper"

class McpTools::SkipReviewTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user(access_level: :trusted)
    @first = pending("first", 2.days.ago)
    @second = pending("second", 1.day.ago)
  end

  def pending(name, created_at)
    Phish::Domain.create!(domain: "#{name}-#{SecureRandom.hex(3)}.com", created_at: created_at,
                          verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))
  end

  def skip(user: @user, scopes: [ "check", "review" ], item_id: @first.public_id)
    mcp_call(McpTools::SkipReview, user: user, scopes: scopes, item_id: item_id)
  end

  test "moves the item to the end of the reviewer's own queue, with no question" do
    assert_equal @first, Review::Queue.new(@user).next_item

    result = skip

    assert_not result.error?, mcp_text(result)
    assert_equal({ item_id: @first.public_id, changed: true, not_changed: nil }, result.structured_content)
    assert_equal @user, Scam::Skip.find_by!(classifiable: @first).user
    assert_equal @second, Review::Queue.new(@user).next_item
    assert_equal @first, Review::Queue.new(create_test_user(access_level: :trusted)).next_item,
                 "another reviewer's queue does not change"
  end

  test "a second skip keeps one skip row" do
    skip
    skip

    assert_equal 1, Scam::Skip.where(user: @user, classifiable: @first).count
  end

  test "the scope is missing" do
    result = skip(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Review queue"
  end

  test "the account level is too low" do
    result = skip(user: create_test_user)

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end

  test "an unknown item is not found" do
    result = skip(item_id: "dom_doesnotexist")

    assert result.error?
    assert_includes mcp_text(result), "not found"
  end

  test "an item that is not in the reviewer's queue is refused" do
    @first.add_classification!(user: @user, category: "impersonation")

    result = skip

    assert result.error?
    assert_includes mcp_text(result), Classifiable::REFUSAL_MESSAGES[:already_classified]
    assert_not Scam::Skip.exists?(classifiable: @first)
  end
end
