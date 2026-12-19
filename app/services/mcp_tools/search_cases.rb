# frozen_string_literal: true

module McpTools
  # pd_search_cases: lists report cases, newest first (Report::Case.search
  # and McpTools::Cursor).
  class SearchCases < BaseTool
    EMPTY = "No case matches this search. Leave out q, status or needs_manual_review to widen it."

    CASE = Schemas.object(
      case_id: Schemas::STRING,
      case_number: Schemas::STRING,
      status: ReportCaseTool::STATUS,
      value: Schemas.nullable(Schemas::STRING),
      needs_manual_review: Schemas::BOOLEAN,
      created_at: Schemas::DATE_TIME
    ).freeze

    tool_name "pd_search_cases"
    title "Search report cases"
    description "Lists report cases, newest first: the abuse reports that phish.directory sends about a " \
                "phishing domain or URL. Use it to find the cases that need manual review " \
                "(needs_manual_review true), the cases in one status, or the case of a domain, URL or case " \
                "number (q). It gives #{Cursor::DEFAULT_LIMIT} cases by default, at most #{Cursor::MAX_LIMIT}; " \
                "pass next_cursor as cursor for the next page. To read one case with its submissions and " \
                "emails, call pd_get_case."
    input_schema(
      properties: {
        status: { type: "string", enum: ReportCaseTool::STATUSES,
                  description: "Optional. Only cases in this status." },
        needs_manual_review: { type: "boolean",
                               description: "Optional. true: only cases that need manual review. false: only the others." },
        q: { type: "string", description: "Optional. Part of the case number, domain or URL, such as example.com." },
        limit: Cursor::LIMIT_INPUT,
        cursor: Cursor::CURSOR_INPUT
      }
    )
    output_schema Schemas.object(
      cases: Schemas.array(CASE),
      next_cursor: Schemas.nullable(Schemas::STRING),
      has_more: Schemas::BOOLEAN
    )
    requires_scope "cases"
    min_level :admin

    def perform(status: nil, needs_manual_review: nil, q: nil, limit: nil, cursor: nil)
      scope = ::Report::Case.kept.includes(:reportable)
      scope = scope.where(status: checked_status(status)) if status
      scope = scope.where(requires_manual_review: needs_manual_review) unless needs_manual_review.nil?
      scope = scope.search(q.strip) if q.present?

      rows, next_cursor, has_more = Cursor.page(scope, column: :created_at, order: :desc, cursor: cursor, limit: limit)
      { cases: rows.map { |kase| row(kase) }, next_cursor: next_cursor, has_more: has_more }
    end

    def notes(data)
      data[:cases].empty? ? [ EMPTY ] : []
    end

    private

    def checked_status(status)
      return status if ReportCaseTool::STATUSES.include?(status)

      raise ToolError, "Unknown status #{status}. Use one of: #{ReportCaseTool::STATUSES.join(', ')}."
    end

    def row(kase)
      {
        case_id: kase.public_id,
        case_number: kase.case_number,
        status: kase.status,
        value: kase.reportable&.observed_value,
        needs_manual_review: kase.requires_manual_review == true,
        created_at: kase.created_at.utc.iso8601
      }
    end
  end
end
