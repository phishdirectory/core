# frozen_string_literal: true

module McpTools
  # What the case tools share: the case_id input, the lookup of a case by
  # its public ID (rpc_...) or its case number (case_...), the result of a
  # case change, and the admin page of a case.
  module ReportCaseTool
    CASE_ID_INPUT = {
      type: "string",
      description: "The case_id of a pd_search_cases result (rpc_...), or the case number (case_...)."
    }.freeze

    STATUSES = ::Report::Case.aasm.states.map { |state| state.name.to_s }.freeze
    STATUS = { type: "string", enum: STATUSES }.freeze

    # The result of pd_escalate_case, pd_resolve_case and pd_retry_submission.
    CHANGE_RESULT = Schemas.object(
      case_id: Schemas::STRING,
      status: STATUS,
      changed: Schemas::BOOLEAN,
      not_changed: Schemas.nullable(Schemas::STRING)
    ).freeze

    private

    def find_case(case_id)
      id = case_id.to_s.strip
      kase = if id.downcase.start_with?("#{::Report::Case.flake_prefix}_")
        ::Report::Case.kept.find_by_flake_id(id)
      else
        ::Report::Case.kept.find_by_public_id(id)
      end
      kase || raise(ToolError.new("Case #{case_id} not found. Use the case_id of a pd_search_cases result.",
                                  code: "not_found"))
    end

    # A display name of the case for a question: the case number and the
    # reported value, cut to BaseWriteTool::LABEL_VALUE_LENGTH characters.
    def case_label(kase) = "#{kase.case_number} (#{label_value(kase.reportable&.observed_value)})"

    def case_page_url(kase) = site_url(url_helpers.admin_report_case_path(kase.public_id))

    def change_result(kase, changed: true)
      { case_id: kase.public_id, status: kase.reload.status, changed: changed, not_changed: nil }
    end

    def unchanged_result(kase) = -> { { case_id: kase.public_id, status: kase.status } }

    # The guard of a change that the case's state machine does not allow.
    def refuse_status!(kase, action)
      raise ToolError, "Case #{kase.case_number} cannot be #{action}: its status is #{kase.status}. " \
                       "Call pd_get_case to read it."
    end
  end
end
