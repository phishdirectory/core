# frozen_string_literal: true

module McpTools
  # pd_search_protections: lists the kept protections, newest first
  # (Phish::Protection.search and McpTools::Cursor).
  class ListProtections < BaseTool
    include ProtectionTool

    EMPTY = "No protection matches this search. Leave out q or kind to widen it."

    PROTECTION = Schemas.object(
      protection_id: Schemas::STRING,
      kind: ProtectionTool::KIND_INPUT,
      value: Schemas::STRING,
      reason: Schemas.nullable(Schemas::STRING),
      author: Schemas.nullable(Schemas::STRING),
      created_at: Schemas::DATE_TIME
    ).freeze

    tool_name "pd_search_protections"
    title "Search protections"
    description "Searches the protected domains and URLs, newest first, with the reason and the admin who added " \
                "each one. No abuse report goes out about a protected value, and its next check gives protected. " \
                "Use it to see if a value is protected, or to find the protection_id for " \
                "pd_remove_protection. It gives #{Cursor::DEFAULT_LIMIT} rows by default, at most " \
                "#{Cursor::MAX_LIMIT}; pass next_cursor as cursor for the next page. To protect a value, call " \
                "pd_add_protection."
    input_schema(
      properties: {
        kind: ProtectionTool::KIND_INPUT.merge(description: "Optional. Only protections of domains or of URLs."),
        q: { type: "string", description: "Optional. Part of the protected value, such as example.org." },
        limit: Cursor::LIMIT_INPUT,
        cursor: Cursor::CURSOR_INPUT
      }
    )
    output_schema Schemas.object(
      protections: Schemas.array(PROTECTION),
      next_cursor: Schemas.nullable(Schemas::STRING),
      has_more: Schemas::BOOLEAN
    )
    requires_scope "protections"
    min_level :admin

    def perform(kind: nil, q: nil, limit: nil, cursor: nil)
      scope = Phish::Protection.kept.includes(:protected_by)
      scope = scope.where(protectable_type: protectable_kind(kind).protection_type) if kind
      scope = scope.search(q) if q.present?

      rows, next_cursor, has_more = Cursor.page(scope, column: :created_at, order: :desc, cursor: cursor, limit: limit)
      { protections: rows.map { |protection| row(protection) }, next_cursor: next_cursor, has_more: has_more }
    end

    def notes(data)
      data[:protections].empty? ? [ EMPTY ] : []
    end

    private

    def row(protection)
      author = protection.protected_by
      {
        protection_id: protection.public_id,
        kind: kind_of(protection),
        value: protection.protectable_value,
        reason: protection.reason,
        author: author && (author.full_name.presence || author.pd_id),
        created_at: protection.created_at.utc.iso8601
      }
    end
  end
end
