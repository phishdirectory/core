# frozen_string_literal: true

module McpTools
  # pd_escalate_case: escalates a report case and emails the team
  # (Report::Case#escalate_by!), after the person confirms.
  class EscalateCase < BaseWriteTool
    include ReportCaseTool

    tool_name "pd_escalate_case"
    title "Escalate a report case"
    description "Escalates a report case and emails the phish.directory team, for a case that the automatic " \
                "reports cannot finish, such as one that needs manual review. It works on a case that is not " \
                "resolved or escalated. Before the change, the client asks the person to confirm; a client " \
                "that cannot ask gets the admin page of the case. To close a case, call pd_resolve_case."
    input_schema(properties: { case_id: ReportCaseTool::CASE_ID_INPUT }, required: %w[case_id])
    output_schema ReportCaseTool::CHANGE_RESULT
    write_hints(open_world: true)
    requires_scope "cases"
    min_level :admin

    def perform(case_id:)
      kase = find_case(case_id)
      refuse_status!(kase, "escalated") unless kase.may_escalate?

      with_confirmation("Escalate case #{case_label(kase)} and email the team?",
                        unchanged: unchanged_result(kase), version: kase.status, target: kase) do
        refuse_status!(kase.reload, "escalated") unless kase.escalate_by!(user)
        change_result(kase)
      end
    end

    def refusal_url(kase) = case_page_url(kase)
  end
end
