# frozen_string_literal: true

module McpTools
  # pd_add_protection: protects a domain or a URL (Phish::Protection), after
  # the person confirms. Later checks of the value give protected.
  class AddProtection < BaseWriteTool
    include ProtectionTool

    tool_name "pd_add_protection"
    title "Protect a domain or URL"
    description "Protects a domain or a URL, so that no abuse report goes out about it from now on, and the " \
                "next check of it gives the verdict protected, whatever the sources say. The stored verdict " \
                "stays until then: a check starts a new one when the stored verdict is 4 hours old. Use it " \
                "for a safe site that a source flags by mistake. A domain protection stops the reports about " \
                "every URL on the domain, but a URL keeps its own verdict; protect a URL to change that. " \
                "Only a domain or a URL can be protected. Without kind, a value " \
                "with a scheme or a path is a URL, and any other value is a domain. Before the change, the " \
                "client asks the person to confirm; a client that cannot ask gets the protections page. To " \
                "see the protections, call pd_search_protections."
    input_schema(
      properties: {
        value: { type: "string", description: "The domain or URL, such as example.org or https://example.org/login." },
        kind: ProtectionTool::KIND_INPUT.merge(description: "Optional. domain or url, when the guess is wrong."),
        reason: { type: "string", description: "Optional. Why the value is safe, for other admins." }
      },
      required: %w[value]
    )
    output_schema ProtectionTool::CHANGE_RESULT
    requires_scope "protections"
    min_level :admin

    def perform(value:, kind: nil, reason: nil)
      kind_name = (kind || McpTools.detect_kind(value)).to_s
      type = protectable_kind(kind_name).protection_type
      _, normalized = kind_and_value(value, kind_name)
      refuse_existing!(type, normalized)

      with_confirmation("Protect #{label_value(normalized)}? No abuse report goes out about it, and its next check gives protected.",
                        unchanged: -> { { protection_id: nil, value: normalized } },
                        version: protection_count(type, normalized), target: nil) do
        protection = create(type, normalized, reason.presence)
        { protection_id: protection.public_id, value: protection.protectable_value, changed: true, not_changed: nil }
      end
    end

    private

    # The version for the confirmation: how many protections of the value
    # exist, removed ones included. A removal is a soft delete, so the count
    # only grows. An add that another admin removes again does not give the
    # count that the person saw.
    def protection_count(type, value)
      Phish::Protection.with_discarded.where(protectable_type: type)
                       .where("LOWER(protectable_value) = ?", value.to_s.downcase).count
    end

    def refuse_existing!(type, value)
      existing = Phish::Protection.protection_for(type, value)
      return unless existing

      raise ToolError, "#{value} is protected already (#{existing.public_id}). Nothing to add."
    end

    def create(type, value, reason)
      Phish::Protection.transaction(requires_new: true) do
        Phish::Protection.create!(protectable_type: type, protectable_value: value, protected_by: user, reason: reason)
      end
    rescue ActiveRecord::RecordNotUnique
      refuse_existing!(type, value)
      raise
    end
  end
end
