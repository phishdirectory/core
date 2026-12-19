# frozen_string_literal: true

module McpTools
  # pd_update_iok_indicator: turns an IOK rule on or off and corrects its
  # severity (Iok::Indicator enabled and severity_override), after the
  # person confirms. PaperTrail records the change.
  class UpdateIokIndicator < BaseWriteTool
    include IokIndicatorTool

    tool_name "pd_update_iok_indicator"
    title "Update an IOK indicator"
    description "Turns an IOK rule on or off, or corrects what a match of it means (severity_override). Use it " \
                "when one rule gives wrong verdicts: turn it off, or set severity_override to suspicious or " \
                "informational. Pass null as severity_override to go back to the rule's own severity. The " \
                "daily sync keeps both changes. Get indicator_id from pd_search_iok_indicators. The change " \
                "applies to later checks only. Before the change, the client asks the person to confirm; a " \
                "client that cannot ask gets the admin page of the indicator."
    input_schema(
      properties: {
        indicator_id: { type: "string", description: "The indicator_id of a pd_search_iok_indicators result (iok_...)." },
        enabled: { type: "boolean", description: "Optional. false turns the rule off, true turns it on." },
        severity_override: {
          type: [ "string", "null" ], enum: [ *Iok::Severity::ALL, nil ],
          description: "Optional. malicious, suspicious or informational; null clears the correction."
        }
      },
      required: %w[indicator_id]
    )
    output_schema Schemas.object(
      IokIndicatorTool::FIELDS.merge(changed: Schemas::BOOLEAN, not_changed: Schemas.nullable(Schemas::STRING))
    )
    requires_scope "iok"
    min_level :admin

    def perform(indicator_id:, **changes)
      indicator = find_indicator(indicator_id)
      changes = checked_changes(indicator, changes)

      with_confirmation(question(indicator, changes),
                        unchanged: -> { indicator_fields(indicator) },
                        version: [ indicator.enabled, indicator.severity_override ], target: indicator) do
        indicator.update!(changes)
        indicator_fields(indicator).merge(changed: true, not_changed: nil)
      end
    end

    def refusal_url(indicator) = site_url(url_helpers.admin_iok_indicator_path(indicator.public_id))

    private

    def find_indicator(indicator_id)
      Iok::Indicator.kept.find_by_public_id(indicator_id.to_s.strip) ||
        raise(ToolError.new("IOK indicator #{indicator_id} not found. Call pd_search_iok_indicators.",
                            code: "not_found"))
    end

    # The changes that differ from the indicator. Raises a ToolError when
    # there is none.
    def checked_changes(indicator, changes)
      if changes.empty?
        raise ToolError, "Pass enabled, severity_override or both. Nothing to change."
      end

      check_severity!(changes[:severity_override], "severity_override") unless changes[:severity_override].nil?
      changes = changes.slice(:enabled, :severity_override).reject { |name, value| indicator.public_send(name) == value }
      return changes if changes.any?

      raise ToolError, "IOK indicator #{indicator.slug} has these values already. Nothing to change."
    end

    def question(indicator, changes)
      actions = []
      actions << (changes[:enabled] ? "turn it on" : "turn it off") if changes.key?(:enabled)
      if changes.key?(:severity_override)
        value = changes[:severity_override]
        actions << (value ? "set its severity to #{value}" : "clear its severity correction")
      end
      "Change IOK indicator #{indicator.slug} (#{indicator.public_id}): #{actions.join(' and ')}? " \
        "It changes later checks."
    end
  end
end
