# frozen_string_literal: true

module McpTools
  # The cursor of every list tool (pd_search_cases, pd_search_protections,
  # pd_search_iok_indicators): base64url JSON of the sort key and the ID of
  # the last row of a page. The next page starts after that row.
  #
  # The ID breaks ties, so two rows with the same key are never skipped or
  # shown twice. A time key is ISO 8601 with microseconds, the precision of
  # a Postgres timestamp.
  module Cursor
    DEFAULT_LIMIT = 20
    MAX_LIMIT = 50

    INVALID = "The cursor is not valid. Pass next_cursor of the last result as it is, or leave cursor out " \
              "for the first page."

    UUID = /\A\h{8}-\h{4}-\h{4}-\h{4}-\h{12}\z/

    # The years of a time key. encode writes the time of a row, so a key
    # outside these years is not one that it made. Postgres refuses some of
    # them (year 300000, 4801 BC), and that must not be an internal error.
    YEARS = 1..9999

    # The limit input of a list tool.
    LIMIT_INPUT = {
      type: "integer", minimum: 1, maximum: MAX_LIMIT,
      description: "Optional. How many rows to give, 1 to #{MAX_LIMIT}. The default is #{DEFAULT_LIMIT}."
    }.freeze

    CURSOR_INPUT = {
      type: "string",
      description: "Optional. next_cursor of the last result, for the next page. Leave it out for the first page."
    }.freeze

    module_function

    def encode(key, id) = Base64.urlsafe_encode64(JSON.generate([ key, id ]), padding: false)

    # The key and the ID of a cursor. Raises a ToolError when the cursor is
    # not one that encode made.
    def decode(cursor)
      key, id = JSON.parse(Base64.urlsafe_decode64(cursor.to_s).force_encoding(Encoding::UTF_8))
      raise ToolError, INVALID unless key.is_a?(String) && id.is_a?(String) && id.match?(UUID)
      # Postgres refuses a NUL character or bytes that are not UTF-8 in a text value.
      raise ToolError, INVALID if !key.valid_encoding? || key.include?("\u0000")

      [ key, id ]
    rescue ArgumentError, EncodingError, JSON::ParserError, TypeError, NoMethodError
      raise ToolError, INVALID
    end

    # The limit, from 1 to MAX_LIMIT, DEFAULT_LIMIT when it is not given.
    def limit(value)
      return DEFAULT_LIMIT if value.nil?

      value.to_i.clamp(1, MAX_LIMIT)
    end

    # One page of scope, sorted by column and then by id, in the order
    # :desc or :asc. Returns the rows, the next cursor (nil on the last
    # page) and has_more.
    def page(scope, column:, order:, cursor: nil, limit: nil)
      table = scope.klass.arel_table
      size = self.limit(limit)
      scope = scope.reorder(table[column].public_send(order), table[:id].public_send(order))
      scope = after(scope, table, column, order, cursor) if cursor

      rows = scope.limit(size + 1).to_a
      has_more = rows.size > size
      rows = rows.first(size)
      next_cursor = encode(key_of(rows.last, column), rows.last.id) if has_more
      [ rows, next_cursor, has_more ]
    end

    def after(scope, table, column, order, cursor)
      key, id = decode(cursor)
      key = parse_key(scope.klass, column, key)
      past = order == :desc ? :lt : :gt
      scope.where(table[column].public_send(past, key)
                               .or(table[column].eq(key).and(table[:id].public_send(past, id))))
    end

    def parse_key(model, column, key)
      return key unless model.type_for_attribute(column.to_s).type == :datetime

      time = Time.iso8601(key)
      raise ToolError, INVALID unless YEARS.cover?(time.utc.year)

      time
    rescue ArgumentError
      raise ToolError, INVALID
    end

    def key_of(row, column)
      value = row.public_send(column)
      value.respond_to?(:utc) ? value.utc.iso8601(6) : value.to_s
    end
  end
end
