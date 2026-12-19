# frozen_string_literal: true

Doorkeeper.configure do
  # Change the ORM that doorkeeper will use (requires ORM extensions installed).
  orm :active_record

  # Doorkeeper's controllers inherit from this, so they get current_user and
  # store_location_for_redirect. The default (ActionController::Base) has
  # neither, and /oauth/authorize raised NameError.
  base_controller "ApplicationController"

  # This block will be called to check whether the resource owner is authenticated or not.
  # A signed-out person comes back to the consent page after login.
  resource_owner_authenticator do
    next current_user if current_user

    store_location_for_redirect
    redirect_to(login_path)
  end

  # Restrict access to the admin web interface
  admin_authenticator do
    current_user&.admin? || redirect_to(login_path)
  end

  # Issue access tokens with refresh token
  use_refresh_token

  # Provide support for an owner to be assigned to each registered application
  enable_application_owner confirmation: false

  # Define access token scopes for your provider
  default_scopes :read
  # The last five are the MCP scopes. An initializer cannot load
  # McpTools::Scopes, so they are literals here, and
  # test/integration/oauth_scopes_config_test.rb keeps the two lists in step.
  # Only a dynamic (MCP) application can get them: see
  # Oauth::AuthorizationsController.
  optional_scopes :write, :admin, :check, :review, :cases, :protections, :iok

  # A confidential client that asks for a token for itself gets only the
  # scopes it had before. Without this, an application with no scopes of its
  # own could ask for any server scope, MCP scopes included.
  scopes_by_grant_type client_credentials: %i[read write admin]

  # Forbids creating/updating applications with arbitrary scopes
  enforce_configured_scopes

  # Change the way access token is authenticated from the request object
  access_token_methods :from_bearer_authorization, :from_access_token_param

  # Redirect URIs use https. A loopback URI (localhost, 127.0.0.1, [::1]) may
  # use http in every environment, so a local MCP client such as Claude Code
  # can sign in to production.
  force_ssl_in_redirect_uri { |uri| !Oauth::RedirectUris.loopback?(uri) }

  # PKCE with S256 only. force_pkce applies to public (non-confidential)
  # applications, which is what MCP clients are.
  pkce_code_challenge_methods %w[S256]
  force_pkce

  # WWW-Authenticate Realm
  realm "phish.directory"

  # Token expiration
  access_token_expires_in 2.hours

  # Authorization code expiration
  authorization_code_expires_in 10.minutes

  # Reuse access token for the same resource owner within an application
  reuse_access_token

  # Grant flows available
  grant_flows %w[authorization_code client_credentials]
end

# The Connected apps page (/oauth/authorized_applications) sits in the
# dashboard, next to the API keys.
Rails.application.config.to_prepare do
  Doorkeeper::AuthorizedApplicationsController.layout "dashboard"

  # The MCP rules for applications and tokens (app/models/concerns/oauth/).
  # Doorkeeper's classes are not reloaded, but these modules are, so the guard
  # compares names: a reload must not add the rules a second time.
  added = ->(klass, mod) { klass.ancestors.any? { |ancestor| ancestor.name == mod.name } }
  Doorkeeper::Application.include(Oauth::McpApplicationRules) unless added.call(Doorkeeper::Application, Oauth::McpApplicationRules)
  Doorkeeper::AccessToken.prepend(Oauth::McpTokenRules) unless added.call(Doorkeeper::AccessToken, Oauth::McpTokenRules)
end
