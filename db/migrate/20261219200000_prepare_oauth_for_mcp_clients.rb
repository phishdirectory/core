# frozen_string_literal: true

# MCP clients register themselves as public clients: they have no secret, and
# they prove the code exchange with PKCE. `dynamic` marks those applications,
# so the MCP rules never touch an application an admin made.
class PrepareOauthForMcpClients < ActiveRecord::Migration[8.1]
  def up
    add_column :oauth_applications, :dynamic, :boolean, default: false, null: false
    change_column_null :oauth_applications, :secret, true

    add_column :oauth_access_grants, :code_challenge, :string
    add_column :oauth_access_grants, :code_challenge_method, :string
  end

  def down
    if select_value("SELECT 1 FROM oauth_applications WHERE secret IS NULL LIMIT 1")
      raise ActiveRecord::IrreversibleMigration, "Public OAuth applications have no secret"
    end

    remove_column :oauth_access_grants, :code_challenge_method
    remove_column :oauth_access_grants, :code_challenge
    change_column_null :oauth_applications, :secret, false
    remove_column :oauth_applications, :dynamic
  end
end
