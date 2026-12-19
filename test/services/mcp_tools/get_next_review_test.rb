# frozen_string_literal: true

require "test_helper"

class McpTools::GetNextReviewTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user(access_level: :trusted)
  end

  def next_review(user: @user, scopes: [ "check", "review" ])
    mcp_call(McpTools::GetNextReview, user: user, scopes: scopes)
  end

  def pending(model, value, created_at: Time.current)
    model.create!(model.observed_attribute => value, created_at: created_at, last_checked_at: 1.hour.ago,
                  verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9,
                                           sources: [ { "service" => "virustotal", "verdict" => "phishing",
                                                        "confidence" => 0.9 } ]))
  end

  test "gives the next item with its verdict, the category keys and the queue size" do
    domain = pending(Phish::Domain, "next-#{SecureRandom.hex(3)}.com")
    pending(Phish::Url, "https://later-#{SecureRandom.hex(3)}.example/a")

    result = next_review

    assert_not result.error?, mcp_text(result)
    data = result.structured_content
    assert_equal domain.public_id, data[:item_id]
    assert_equal "domain", data[:kind]
    assert_equal domain.domain, data[:value]
    assert_equal domain.verdict.public_id, data.dig(:verdict, :verdict_id)
    assert_equal "virustotal", data.dig(:verdict, :sources, 0, :service)
    assert_equal 2, data[:queue_remaining]

    categories = data[:scam_categories]
    assert_equal Scam::CATEGORIES.sort, categories.map { |category| category[:key] }.sort
    impersonation = categories.find { |category| category[:key] == "impersonation" }
    assert_equal "Impersonation Scams", impersonation[:label]
    assert_includes impersonation[:subcategories], "bank_financial"
  end

  # A classification sets the consensus category, so the item leaves the
  # queue (Classifiable.needs_classification). The result must still never
  # carry a category or a vote, so the reviewer is not biased.
  test "gives no scam category and no classifications of other reviewers" do
    pending(Phish::Domain, "fields-#{SecureRandom.hex(3)}.com")

    data = next_review.structured_content

    assert_equal %i[item_id kind value verdict scam_categories queue_remaining skipped].sort, data.keys.sort
    assert_equal McpTools::Schemas::VERDICT[:properties].keys.sort, data[:verdict].keys.sort
  end

  test "an empty queue gives no item and says so" do
    result = next_review

    assert_not result.error?, mcp_text(result)
    data = result.structured_content
    assert_nil data[:item_id]
    assert_equal 0, data[:queue_remaining]
    assert_includes result.content.last[:text], "empty"
  end

  test "the scope is missing" do
    result = next_review(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Review queue"
  end

  test "the account level is too low" do
    result = next_review(user: create_test_user)

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end

  test "an item that the reviewer did not skip has skipped false" do
    pending(Phish::Domain, "fresh-#{SecureRandom.hex(3)}.com")

    result = next_review

    assert_equal false, result.structured_content[:skipped]
    assert_not result.content.any? { |part| part[:text] == McpTools::GetNextReview::SKIPPED }
  end

  # Skipped items stay in the queue, at its end. When the next item is one
  # that the reviewer skipped, only skipped items are left, so the agent
  # must stop and not show the same item again and again.
  test "an item that the reviewer skipped already has skipped true and a note to stop" do
    domain = pending(Phish::Domain, "skipped-#{SecureRandom.hex(3)}.com")
    domain.record_skip!(@user)

    result = next_review

    data = result.structured_content
    assert_equal domain.public_id, data[:item_id]
    assert_equal true, data[:skipped]
    assert_equal 1, data[:queue_remaining]
    assert_equal McpTools::GetNextReview::SKIPPED, result.content.last[:text]
  end

  test "an empty queue has skipped false" do
    assert_equal false, next_review.structured_content[:skipped]
  end
end
