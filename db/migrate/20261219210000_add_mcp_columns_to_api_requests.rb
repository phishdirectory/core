# frozen_string_literal: true

# The MCP tool and the agent's intent of a /mcp request (McpController).
class AddMcpColumnsToApiRequests < ActiveRecord::Migration[8.1]
  def change
    add_column :api_requests, :mcp_tool, :string
    add_column :api_requests, :mcp_intent, :text
  end
end
