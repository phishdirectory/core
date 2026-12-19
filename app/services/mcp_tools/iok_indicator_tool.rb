# frozen_string_literal: true

module McpTools
  # What the IOK tools share: the fields of an indicator and the check of a
  # severity. The title of a rule comes from the community corpus
  # (phish-report/IOK), so it is untrusted content.
  module IokIndicatorTool
    SEVERITY = { type: "string", enum: Iok::Severity::ALL }.freeze

    FIELDS = {
      indicator_id: Schemas::STRING,
      slug: Schemas::STRING,
      severity: SEVERITY,
      severity_override: Schemas.nullable(SEVERITY),
      effective_severity: SEVERITY,
      enabled: Schemas::BOOLEAN,
      source: Schemas::STRING,
      untrusted_content: Schemas.object(title: Schemas::STRING)
    }.freeze

    INDICATOR = Schemas.object(FIELDS).freeze

    private

    def indicator_fields(indicator)
      {
        indicator_id: indicator.public_id,
        slug: indicator.slug,
        severity: indicator.severity,
        severity_override: indicator.severity_override,
        effective_severity: indicator.effective_severity,
        enabled: indicator.enabled,
        source: indicator.source,
        untrusted_content: { title: indicator.title }
      }
    end

    def check_severity!(severity, name)
      return if Iok::Severity.valid?(severity)

      raise ToolError, "Unknown #{name} #{severity}. Use one of: #{Iok::Severity::ALL.join(', ')}."
    end
  end
end
