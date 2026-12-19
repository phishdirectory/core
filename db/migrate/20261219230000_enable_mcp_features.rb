# frozen_string_literal: true

# The launch of the MCP server: turns the Flipper flags mcp_server (/mcp) and
# mcp_staff_tools (the phase 2 staff tools) on for everyone. The account
# level and the token scopes still decide which tools a person gets. The
# flags stay in /admin/flipper as kill switches: turning one off is the
# rollback (docs/designs/mcp-server.md, "Rollout").
#
# A database made from db/schema.rb (development setup, test, CI) does not
# run this migration, so the flags stay off there.
class EnableMcpFeatures < ActiveRecord::Migration[8.1]
  FLAGS = %i[mcp_server mcp_staff_tools].freeze

  def up
    return unless flipper_ready?

    # enable adds a flag that does not exist. The gate for everyone replaces
    # the gates of single accounts (Flipper clears them), so a flag that was
    # on for the owner only is on for everyone after this.
    FLAGS.each { |flag| Flipper.enable(flag) }
  end

  def down
    return unless flipper_ready?

    FLAGS.each { |flag| Flipper.disable(flag) }
  end

  private

  def flipper_ready?
    table_exists?(:flipper_features) && table_exists?(:flipper_gates)
  end
end
