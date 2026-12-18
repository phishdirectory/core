# frozen_string_literal: true

module Api
  module V1
    module Identity
      # Service-to-service user management, behind the identity_api_enabled flag.
      class BaseController < Api::V1::BaseController
        before_action :require_service!
        before_action :require_identity_api_enabled!

        private

        def require_identity_api_enabled!
          return if Flipper.enabled?(:identity_api_enabled)

          render json: { error: "Identity API is not enabled" }, status: :service_unavailable
        end
      end
    end
  end
end
