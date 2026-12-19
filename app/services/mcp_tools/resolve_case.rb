# frozen_string_literal: true

module McpTools
  # pd_resolve_case: resolves a report case (Report::Case#resolve_with_lock!),
  # after the person confirms.
  class ResolveCase < BaseWriteTool
    include ReportCaseTool

    tool_name "pd_resolve_case"
    title "Resolve a report case"
    description "Resolves a report case, when the reported site is down or nothing more is to be done. It " \
                "works on a case that is awaiting_response, partially_resolved or escalated. Before the " \
                "change, the client asks the person to confirm; a client that cannot ask gets the admin page " \
                "of the case. To hand a case to the team, call pd_escalate_case."
    input_schema(properties: { case_id: ReportCaseTool::CASE_ID_INPUT }, required: %w[case_id])
    output_schema ReportCaseTool::CHANGE_RESULT
    requires_scope "cases"
    min_level :admin

    def perform(case_id:)
      kase = find_case(case_id)
      refuse_status!(kase, "resolved") unless kase.may_resolve?

      with_confirmation("Resolve case #{case_label(kase)}?",
                        unchanged: unchanged_result(kase), version: kase.status, target: kase) do
        refuse_status!(kase.reload, "resolved") unless kase.resolve_with_lock!
        change_result(kase)
      end
    end

    def refusal_url(kase) = case_page_url(kase)
  end
end
