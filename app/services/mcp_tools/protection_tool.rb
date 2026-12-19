# frozen_string_literal: true

module McpTools
  # What the protection tools share: the kinds that can be protected, the
  # result of a protection change, and the admin page of the protections.
  module ProtectionTool
    # The kinds whose model is a Phish::Protection type: domain and url.
    KINDS = McpTools::KIND_MODELS.values.select(&:protection_type).map(&:name).freeze

    KIND_INPUT = { type: "string", enum: KINDS }.freeze

    # The result of pd_add_protection and pd_remove_protection.
    CHANGE_RESULT = Schemas.object(
      protection_id: Schemas.nullable(Schemas::STRING),
      value: Schemas::STRING,
      changed: Schemas::BOOLEAN,
      not_changed: Schemas.nullable(Schemas::STRING)
    ).freeze

    def refusal_url(_target) = site_url(url_helpers.admin_protections_path)

    private

    # The McpTools::Kind of a kind name that can be protected, or a
    # ToolError.
    def protectable_kind(name)
      kind = McpTools::KIND_MODELS[name.to_s]
      return kind if kind&.protection_type

      raise ToolError, "Only a domain or a URL can be protected, not #{name.to_s.humanize(capitalize: false)}. " \
                       "Pass kind #{KINDS.join(' or ')}."
    end

    def kind_of(protection)
      McpTools::KIND_MODELS.values.find { |kind| kind.protection_type == protection.protectable_type }&.name
    end
  end
end
