# frozen_string_literal: true

# Reports from MCP agents about the tools (pd_feedback, McpFeedback). Admins
# read them grouped by fingerprint at /admin/mcp_feedbacks.
class CreateMcpFeedbacks < ActiveRecord::Migration[8.1]
  def change
    create_table :mcp_feedbacks, id: :uuid do |t|
      t.references :user, type: :uuid, null: false, foreign_key: { on_delete: :cascade }
      # OauthUnusedClientsCleanupJob deletes a client once its tokens are
      # revoked. The report stays.
      t.references :oauth_application, type: :uuid, foreign_key: { on_delete: :nullify }
      t.string :category, null: false
      t.string :tool
      t.string :summary, null: false
      t.text :details
      t.boolean :blocked, null: false, default: false
      t.text :intent
      t.string :fingerprint, limit: 8, null: false
      t.datetime :resolved_at
      t.references :resolved_by, type: :uuid, foreign_key: { to_table: :users, on_delete: :nullify }

      t.timestamps
    end

    add_index :mcp_feedbacks, [ :fingerprint, :resolved_at ]
    add_index :mcp_feedbacks, :created_at
  end
end
