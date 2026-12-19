# frozen_string_literal: true

module McpTools
  # pd_feedback: an agent reports a problem with the tools, or asks for a tool
  # that does not exist. It stores one McpFeedback row, which admins read at
  # /admin/mcp_feedbacks.
  #
  # tool is a free string in the schema, so the schema is the same for every
  # person. perform checks it against the tools that the person can see.
  class Feedback < BaseTool
    RECORDED = "Recorded. Continue with the tools you have."

    CATEGORY_DESCRIPTION = "wrong_result: a result looks wrong or old. missing_field: a result lacks data you " \
                           "needed. confusing_description: a description, argument or result was hard to use. " \
                           "error: a tool failed. missing_tool: no tool does the job. other: anything else."

    OUTPUT = Schemas.object(
      feedback_id: Schemas::STRING,
      fingerprint: Schemas::STRING,
      status: { type: "string", enum: [ "open" ] }
    ).freeze

    tool_name "pd_feedback"
    title "Report a problem with the tools"
    description "Report a problem with these tools, or ask for a tool that does not exist. Call it, without " \
                "being asked, when a tool fails, gives a result that looks wrong, lacks a field you needed, or " \
                "has a confusing description. It does not report a phishing link: use pd_check for that. " \
                "Leave out names, email addresses and other personal details. Then continue with the " \
                "person's request."
    input_schema(
      properties: {
        category: { type: "string", enum: McpFeedback::CATEGORIES, description: CATEGORY_DESCRIPTION },
        summary: {
          type: "string",
          description: "One sentence on the problem, #{McpFeedback::SUMMARY_LENGTH} characters or fewer. " \
                       "Longer text is cut."
        },
        tool: { type: "string", description: "The name of the tool the report is about, such as pd_check. Leave it out for the whole server." },
        details: {
          type: "string",
          description: "What you called, what you expected and what you got, #{McpFeedback::DETAILS_LENGTH} " \
                       "characters or fewer."
        },
        blocked: { type: "boolean", description: "true when the problem stopped you from finishing the task." }
      },
      required: %w[category summary]
    )
    output_schema OUTPUT
    annotations(read_only_hint: false, destructive_hint: false, idempotent_hint: false, open_world_hint: false)
    requires_scope "check"
    min_level :user

    def perform(category:, summary:, tool: nil, details: nil, blocked: false)
      unless McpFeedback::CATEGORIES.include?(category)
        raise ToolError, "Unknown category #{category}. Use one of: #{McpFeedback::CATEGORIES.join(', ')}."
      end
      raise ToolError, "summary is blank. Say the problem in one sentence." if summary.to_s.strip.empty?

      tool = tool.to_s.strip.presence
      check_tool!(tool) if tool

      if McpFeedback.limit_reached?(user)
        raise ToolError.new("This account sent #{McpFeedback::DAILY_LIMIT} reports a day, the limit. Do not " \
                            "send more today. Continue with the tools you have.", code: "rate_limited")
      end

      feedback = McpFeedback.create!(user: user, oauth_application: server_context&.dig(:application),
                                     category: category, tool: tool, summary: summary, details: details,
                                     blocked: blocked == true, intent: intent)
      { feedback_id: feedback.public_id, fingerprint: feedback.fingerprint, status: "open" }
    end

    def notes(_data) = [ RECORDED ]

    private

    def check_tool!(tool)
      names = McpTools.for(user).map(&:name_value)
      return if names.include?(tool)

      raise ToolError, "Unknown tool #{tool}. Use one of: #{names.join(', ')}, or leave tool out for the whole server."
    end
  end
end
