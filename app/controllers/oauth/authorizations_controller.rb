# frozen_string_literal: true

module Oauth
  # The consent page of the OAuth server: GET /oauth/authorize shows it, POST
  # approves, DELETE denies. Doorkeeper does the OAuth work.
  #
  # A dynamic application (an MCP client: it registered itself or uses a
  # client ID metadata document) gets the MCP consent rules of
  # Oauth::ConsentScopes. Every other application keeps Doorkeeper's normal
  # scopes, except that it can never get an MCP scope.
  class AuthorizationsController < Doorkeeper::AuthorizationsController
    layout "application"

    before_action :load_client_metadata_document
    before_action :check_resource, only: %i[new create]
    before_action :normalize_scope, only: %i[new create destroy]
    before_action :drop_unapproved_scopes, only: :create

    helper_method :consent_scopes, :mcp_application?

    private

    def consent_scopes
      @consent_scopes ||= Oauth::ConsentScopes.new(
        user: current_resource_owner, requested: params[:scope], previous: previous_token_scopes
      )
    end

    def mcp_application?
      client_application&.dynamic? || false
    end

    # Runs before Doorkeeper reads the scope. A dynamic application asks for
    # what the person may grant (all of it when it names nothing). Any other
    # application loses the MCP names; a scope left blank stays blank, so
    # Doorkeeper uses the default scope.
    def normalize_scope
      if mcp_application?
        params[:scope] = consent_scopes.requested_scope
      elsif params[:scope].present?
        mcp_names = McpTools::Scopes.expand(params[:scope])
        params[:scope] = params[:scope].to_s.split.reject { |name| mcp_names.include?(name) }.join(" ")
      end
    end

    # Doorkeeper grants the scope string of the form. For a dynamic
    # application, keep check and the scopes whose box the person checked.
    def drop_unapproved_scopes
      params[:scope] = consent_scopes.granted_scope(params[:scopes]) if mcp_application?
    end

    def client_application
      return @client_application if defined?(@client_application)

      @client_application = Doorkeeper::Application.find_by(uid: params[:client_id].to_s)
    end

    def previous_token_scopes
      return if client_application.nil? || current_resource_owner.nil?

      Doorkeeper::AccessToken.where(application: client_application, resource_owner_id: current_resource_owner.id, revoked_at: nil)
                             .order(created_at: :desc).pick(:scopes)
    end

    # A client_id that is an HTTPS URL names a client ID metadata document.
    # Fetch it (or the kept copy) before Doorkeeper looks the client up.
    # An error renders here, never redirects: the redirect URI is not
    # trusted until the document is.
    def load_client_metadata_document
      return unless Oauth::ClientMetadataDocument.client_id?(params[:client_id])

      Oauth::ClientMetadataDocument.new(params[:client_id]).application
    rescue Oauth::InvalidClientMetadataError => e
      render :unavailable, status: :bad_request, locals: { message: "This app's details could not be checked: #{e.message}." }
    end

    # RFC 8707: a client names the server it wants a token for. This server
    # issues tokens for the MCP endpoint only, so any other resource is
    # refused before the person sees the consent page.
    def check_resource
      resource = params[:resource]
      return if resource.blank?
      return if resource.to_s.chomp("/") == Oauth::Metadata.from_request(request).resource

      render :unavailable, status: :bad_request, locals: { message: "This server cannot issue a token for #{resource}." }
    end
  end
end
