# frozen_string_literal: true

module Oauth
  # Prepended to Doorkeeper::AccessToken (config/initializers/doorkeeper.rb).
  #
  # reuse_access_token hands out a matching live token instead of a new one.
  # Two installs of one MCP client (one client ID metadata document, two
  # machines) would then share a token and its refresh token, and the first
  # refresh would end the other install's session. A dynamic application
  # always gets a new token.
  module McpTokenRules
    def reusable?
      return false if application&.dynamic?

      super
    end
  end
end
