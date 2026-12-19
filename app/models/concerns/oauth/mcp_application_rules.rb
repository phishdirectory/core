# frozen_string_literal: true

module Oauth
  # Mixed into Doorkeeper::Application (config/initializers/doorkeeper.rb).
  #
  # Only a dynamic application (an MCP client) can hold an MCP scope. The
  # consent page and the client_credentials scope limit already keep MCP
  # scopes from other applications; this stops an admin from listing one by
  # hand.
  module McpApplicationRules
    extend ActiveSupport::Concern

    included do
      validate :mcp_scopes_only_for_dynamic_applications
    end

    private

    def mcp_scopes_only_for_dynamic_applications
      return if dynamic?
      return if McpTools::Scopes.expand(scopes.to_s).empty?

      errors.add(:scopes, "can hold MCP scopes only for an MCP client (a dynamic application)")
    end
  end
end
