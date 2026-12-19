# frozen_string_literal: true

module Api
  module V1
    class BaseController < ActionController::API
      # Do not wrap the JSON body under a root key. Rails would infer the key
      # from the controller name, so Domain::DomainsController would set
      # params[:domain] to a Parameters hash and shadow the real scalar
      # parameter the action reads.
      wrap_parameters false

      before_action :authenticate_request!
      before_action :require_user_agent!
      # PaperTrail records this person as the author of a change made in the request.
      before_action :set_paper_trail_whodunnit
      # After the before_actions, so a request they refuse writes no row.
      include ApiRequestLogging

      rescue_from ActiveRecord::RecordNotFound, with: :not_found
      rescue_from ActiveRecord::RecordInvalid, with: :unprocessable_entity
      rescue_from ActionController::ParameterMissing, with: :bad_request

      protected

      attr_reader :current_user, :current_api_key, :current_service, :current_service_key

      def authenticate_request!
        credential = ApiCredential.authenticate(ApiCredential.from(request))
        return unauthorized! unless credential

        case credential
        when UserApiKey
          @current_api_key = credential
          @current_user = credential.user
        when Service::Key
          @current_service_key = credential
          @current_service = credential.service
        end
      end

      def user_for_paper_trail
        current_user&.pd_id
      end

      def require_user_agent!
        return if request.user_agent.present?

        render json: {
          error: "User-Agent header is required",
          hint: "Please include a User-Agent header identifying your application (e.g., 'MyApp/1.0.0')"
        }, status: :bad_request
      end

      def user_authenticated?
        @current_user.present?
      end

      def service_authenticated?
        @current_service.present?
      end

      def require_user!
        unauthorized!("User authentication required") unless user_authenticated?
      end

      def require_service!
        unauthorized!("Service authentication required") unless service_authenticated?
      end

      def require_access_level!(level)
        return if current_user&.at_least?(level)

        render json: { error: "#{level.to_s.titleize} access required" }, status: :forbidden
      end

      def require_admin!
        require_access_level!(:admin)
      end

      def unauthorized!(message = "Invalid or missing API key")
        render json: { error: message }, status: :unauthorized
      end

      def not_found
        render json: { error: "Resource not found" }, status: :not_found
      end

      def unprocessable_entity(exception)
        render json: { error: exception.message }, status: :unprocessable_entity
      end

      def bad_request(exception)
        render json: { error: "Missing parameter: #{exception.param}" }, status: :bad_request
      end

      private

      def loggable_authenticatable
        @current_api_key || @current_service_key
      end
    end
  end
end
