# frozen_string_literal: true

module McpTools
  # pd_search_iok_indicators: lists IOK indicators by slug
  # (Iok::Indicator.search, .with_effective_severity and McpTools::Cursor).
  class SearchIokIndicators < BaseTool
    include IokIndicatorTool

    EMPTY = "No IOK indicator matches this search. Leave out q, severity or enabled to widen it."

    tool_name "pd_search_iok_indicators"
    title "Search IOK indicators"
    description "Lists the IOK indicators by slug: the phishing kit rules that phish.directory matches against " \
                "the page of a domain or URL. Each has a severity: malicious gives phishing, suspicious gives " \
                "suspicious, informational gives no verdict. Use it to find the rule behind a wrong verdict " \
                "(the slug is in iok_matches of pd_get_verdict), then call pd_update_iok_indicator to turn it " \
                "off or correct its severity. It gives #{Cursor::DEFAULT_LIMIT} rows by default, at most " \
                "#{Cursor::MAX_LIMIT}; pass next_cursor as cursor for the next page."
    input_schema(
      properties: {
        q: { type: "string", description: "Optional. Part of the slug or title, such as webflow." },
        severity: IokIndicatorTool::SEVERITY.merge(
          description: "Optional. Only rules with this effective severity (the override, else the rule's own)."
        ),
        enabled: { type: "boolean", description: "Optional. true: only rules that are on. false: only rules that are off." },
        limit: Cursor::LIMIT_INPUT,
        cursor: Cursor::CURSOR_INPUT
      }
    )
    output_schema Schemas.object(
      indicators: Schemas.array(IokIndicatorTool::INDICATOR),
      next_cursor: Schemas.nullable(Schemas::STRING),
      has_more: Schemas::BOOLEAN
    )
    requires_scope "iok"
    min_level :admin

    def perform(q: nil, severity: nil, enabled: nil, limit: nil, cursor: nil)
      scope = Iok::Indicator.kept
      scope = scope.search(q) if q.present?
      if severity
        check_severity!(severity, "severity")
        scope = scope.with_effective_severity(severity)
      end
      scope = scope.where(enabled: enabled) unless enabled.nil?

      rows, next_cursor, has_more = Cursor.page(scope, column: :slug, order: :asc, cursor: cursor, limit: limit)
      { indicators: rows.map { |indicator| indicator_fields(indicator) }, next_cursor: next_cursor, has_more: has_more }
    end

    def notes(data)
      data[:indicators].empty? ? [ EMPTY ] : []
    end
  end
end
