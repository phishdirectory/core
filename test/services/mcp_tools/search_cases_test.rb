# frozen_string_literal: true

require "test_helper"

class McpTools::SearchCasesTest < ActiveSupport::TestCase
  setup do
    @admin = create_test_user(access_level: :admin)
    @old = create_test_report_case
    @old.update_columns(created_at: 2.days.ago)
    @review = create_test_report_case
    @review.update_columns(created_at: 1.day.ago, requires_manual_review: true, status: "escalated")
    @new = create_test_report_case
  end

  def search(user: @admin, scopes: %w[check cases], **arguments)
    mcp_call(McpTools::SearchCases, user: user, scopes: scopes, **arguments)
  end

  def ids(result) = result.structured_content[:cases].map { |row| row[:case_id] }

  test "lists cases newest first with the fields of each case" do
    result = search

    assert_not result.error?, mcp_text(result)
    assert_equal [ @new, @review, @old ].map(&:public_id), ids(result)
    row = result.structured_content[:cases].first
    assert_equal @new.case_number, row[:case_number]
    assert_equal "pending", row[:status]
    assert_equal @new.reportable.domain, row[:value]
    assert_equal false, row[:needs_manual_review]
    assert_equal false, result.structured_content[:has_more]
    assert_nil result.structured_content[:next_cursor]
  end

  test "filters by status, manual review and text" do
    assert_equal [ @review.public_id ], ids(search(needs_manual_review: true))
    assert_equal [ @new.public_id, @old.public_id ], ids(search(needs_manual_review: false))
    assert_equal [ @review.public_id ], ids(search(status: "escalated"))
    assert_equal [ @old.public_id ], ids(search(q: @old.reportable.domain))
    assert_equal [ @old.public_id ], ids(search(q: @old.case_number))
  end

  test "pages with a cursor" do
    first = search(limit: 2)
    assert_equal true, first.structured_content[:has_more]

    second = search(limit: 2, cursor: first.structured_content[:next_cursor])
    assert_equal [ @old.public_id ], ids(second)
    assert_equal false, second.structured_content[:has_more]
  end

  test "leaves out discarded cases" do
    @old.discard!

    assert_not_includes ids(search), @old.public_id
  end

  test "a bad cursor or status is a tool error" do
    result = search(cursor: "nonsense!")
    assert result.error?
    assert_includes mcp_text(result), "next_cursor"

    result = search(status: "lost")
    assert result.error?
    assert_includes mcp_text(result), "awaiting_response"
  end

  test "an empty result says how to widen the search" do
    result = search(q: "nothing-matches-this")

    assert_empty result.structured_content[:cases]
    assert_includes result.content.last[:text], "No case"
  end

  test "the scope is missing" do
    result = search(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Report cases"
  end

  test "the account level is too low" do
    result = search(user: create_test_user(access_level: :trusted))

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end
end
