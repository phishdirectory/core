# frozen_string_literal: true

module Api
  module V1
    # Public: no authentication.
    class HealthController < ActionController::API
      def show
        render json: {
          status: "ok",
          timestamp: Time.current.iso8601,
          version: PhishDirectory::VERSION
        }
      end
    end
  end
end
