# frozen_string_literal: true

module Api
  module V1
    module Auth
      # Unauthenticated on purpose: these endpoints are how a caller checks or
      # obtains a credential.
      class AuthController < ActionController::API
        def authenticate
          service_key = Service::Key.authenticate(ApiCredential.from(request))

          if service_key
            render json: {
              authenticated: true,
              service: {
                id: service_key.service.id,
                name: service_key.service.name
              },
              key_id: service_key.id
            }
          else
            render json: { error: "Invalid API key" }, status: :unauthorized
          end
        end

        # Token issuance is Doorkeeper's job. These two answer with where to go.
        def token
          render json: {
            error: "Use /oauth/token for OAuth 2.0 token exchange"
          }, status: :not_implemented
        end

        def refresh
          render json: {
            error: "Use /oauth/token with grant_type=refresh_token for token refresh"
          }, status: :not_implemented
        end
      end
    end
  end
end
