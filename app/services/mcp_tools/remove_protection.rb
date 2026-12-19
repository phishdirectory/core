# frozen_string_literal: true

module McpTools
  # pd_remove_protection: removes one protection (a soft delete with
  # Discard), after the person confirms.
  class RemoveProtection < BaseWriteTool
    include ProtectionTool

    tool_name "pd_remove_protection"
    title "Remove a protection"
    description "Removes one protection of a domain or URL. After that, a check of the value can give " \
                "phishing again, and abuse reports about it can go out. Pass the protection_id of a " \
                "pd_list_protections result; it removes exactly that one. Only an admin can add the " \
                "protection again, with pd_add_protection. Before the change, the client asks the person to " \
                "confirm; a client that cannot ask gets the protections page."
    input_schema(
      properties: {
        protection_id: { type: "string", description: "The protection_id of a pd_list_protections result (prt_...)." }
      },
      required: %w[protection_id]
    )
    output_schema ProtectionTool::CHANGE_RESULT
    write_hints(destructive: true)
    requires_scope "protections"
    min_level :admin

    def perform(protection_id:)
      protection = Phish::Protection.kept.find_by_public_id(protection_id.to_s.strip)
      unless protection
        raise ToolError.new("Protection #{protection_id} not found. It does not exist or is removed already. " \
                            "Call pd_list_protections.", code: "not_found")
      end

      with_confirmation("Remove the protection of #{protection.protectable_value} (#{protection.public_id})? " \
                        "Later checks can flag it again.",
                        unchanged: -> { { protection_id: protection.public_id, value: protection.protectable_value } },
                        version: protection.kept?, target: protection) do
        protection.discard!
        { protection_id: protection.public_id, value: protection.protectable_value, changed: true, not_changed: nil }
      end
    end
  end
end
