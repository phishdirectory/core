# frozen_string_literal: true

require "test_helper"

class McpTools::CursorTest < ActiveSupport::TestCase
  setup do
    @admin = create_test_user(access_level: :admin)
    @rows = 5.times.map do |index|
      Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: "cursor-#{index}.example.com",
                                protected_by: @admin, created_at: Time.utc(2026, 1, 1, 0, 0, index))
    end
  end

  def page(cursor: nil, limit: 2)
    McpTools::Cursor.page(Phish::Protection.kept, column: :created_at, order: :desc, cursor: cursor, limit: limit)
  end

  test "encode and decode give back the key and the id" do
    cursor = McpTools::Cursor.encode("2026-01-01T00:00:00.000000Z", @rows.first.id)

    assert_match(/\A[A-Za-z0-9_-]+\z/, cursor, "base64url without padding")
    assert_equal [ "2026-01-01T00:00:00.000000Z", @rows.first.id ], McpTools::Cursor.decode(cursor)
  end

  test "pages through every row newest first, with no row twice" do
    seen = []
    cursor = nil
    loop do
      rows, next_cursor, has_more = page(cursor: cursor)
      seen.concat(rows)
      assert_equal has_more, !next_cursor.nil?
      break unless has_more

      cursor = next_cursor
    end

    assert_equal @rows.reverse.map(&:id), seen.map(&:id)
  end

  test "rows with the same key are split by id" do
    same = Time.utc(2026, 2, 1)
    Phish::Protection.update_all(created_at: same)

    ids = []
    cursor = nil
    3.times do
      rows, cursor, = page(cursor: cursor)
      ids.concat(rows.map(&:id))
    end

    assert_equal @rows.map(&:id).sort.reverse, ids
  end

  test "a bad cursor is a tool error" do
    [ "nonsense!", Base64.urlsafe_encode64("[1]"), Base64.urlsafe_encode64(%(["x","not-a-uuid"])),
      McpTools::Cursor.encode("not a time", @rows.first.id) ].each do |cursor|
      error = assert_raises(McpTools::ToolError, cursor) { page(cursor: cursor) }
      assert_includes error.message, "next_cursor"
    end
  end

  test "a time key out of the range of the database is a tool error" do
    [ "300000-01-01T00:00:00.000000Z", "-4800-01-01T00:00:00.000000Z", "10000-01-01T00:00:00Z",
      "2026-13-40T00:00:00Z" ].each do |key|
      error = assert_raises(McpTools::ToolError, key) { page(cursor: McpTools::Cursor.encode(key, @rows.first.id)) }
      assert_includes error.message, "next_cursor"
    end
  end

  test "a text key with a NUL character is a tool error" do
    cursor = McpTools::Cursor.encode("slug\u0000x", @rows.first.id)

    error = assert_raises(McpTools::ToolError) do
      McpTools::Cursor.page(Iok::Indicator.kept, column: :slug, order: :asc, cursor: cursor)
    end
    assert_includes error.message, "next_cursor"
  end

  test "a key that is not UTF-8 is a tool error" do
    cursor = Base64.urlsafe_encode64(%(["a\xFFb","#{@rows.first.id}"]).b, padding: false)

    error = assert_raises(McpTools::ToolError) do
      McpTools::Cursor.page(Iok::Indicator.kept, column: :slug, order: :asc, cursor: cursor)
    end
    assert_includes error.message, "next_cursor"
  end

  test "the limit is 20 by default and at most 50" do
    assert_equal 20, McpTools::Cursor.limit(nil)
    assert_equal 50, McpTools::Cursor.limit(500)
    assert_equal 1, McpTools::Cursor.limit(0)
    assert_equal 7, McpTools::Cursor.limit(7)
  end
end
