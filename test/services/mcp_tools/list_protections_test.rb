# frozen_string_literal: true

require "test_helper"

class McpTools::ListProtectionsTest < ActiveSupport::TestCase
  setup do
    @admin = create_test_user(access_level: :admin, first_name: "Ada", last_name: "Admin")
    @domain = Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: "ours.example.com",
                                        protected_by: @admin, reason: "Our site", created_at: 2.days.ago)
    @url = Phish::Protection.create!(protectable_type: "Phish::Url", protectable_value: "https://partner.example.org/login",
                                     protected_by: @admin, created_at: 1.day.ago)
    @gone = Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: "gone.example.com",
                                      protected_by: @admin)
    @gone.discard!
  end

  def list(user: @admin, scopes: %w[check protections], **arguments)
    mcp_call(McpTools::ListProtections, user: user, scopes: scopes, **arguments)
  end

  def ids(result) = result.structured_content[:protections].map { |row| row[:protection_id] }

  test "lists kept protections newest first, with value, reason and author" do
    result = list

    assert_not result.error?, mcp_text(result)
    assert_equal [ @url.public_id, @domain.public_id ], ids(result)
    row = result.structured_content[:protections].last
    assert_equal "domain", row[:kind]
    assert_equal "ours.example.com", row[:value]
    assert_equal "Our site", row[:reason]
    assert_equal "Ada Admin", row[:author]
  end

  test "filters by kind and by part of the value" do
    assert_equal [ @domain.public_id ], ids(list(kind: "domain"))
    assert_equal [ @url.public_id ], ids(list(kind: "url"))
    assert_equal [ @url.public_id ], ids(list(q: "PARTNER"))
  end

  test "pages with a cursor" do
    first = list(limit: 1)
    second = list(limit: 1, cursor: first.structured_content[:next_cursor])

    assert_equal [ @domain.public_id ], ids(second)
    assert_equal false, second.structured_content[:has_more]
  end

  test "a kind that cannot be protected is a tool error" do
    result = list(kind: "email")

    assert result.error?
    assert_includes mcp_text(result), "domain"
  end

  test "the scope is missing" do
    result = list(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Protections"
  end

  test "the account level is too low" do
    result = list(user: create_test_user(access_level: :trusted))

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end
end
