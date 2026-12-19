# frozen_string_literal: true

module Admin
  class ApiRequestsController < BaseController
    # Each filter param maps its allowed values to the ApiRequest scope they apply.
    SCOPE_FILTERS = {
      status: { "success" => :successful, "client_error" => :client_errors, "server_error" => :server_errors },
      time: { "today" => :today, "week" => :this_week },
      auth_type: { "user" => :for_user_keys, "service" => :for_service_keys, "oauth" => :for_oauth_applications }
    }.freeze

    DEFAULT_SLOW_THRESHOLD_MS = 1000

    def index
      requests = ApiRequest.recent.includes(:authenticatable, :user)

      SCOPE_FILTERS.each do |param, scopes|
        scope = scopes[params[param]]
        requests = requests.public_send(scope) if scope
      end

      @slow_threshold_ms = params[:threshold].presence&.to_i || DEFAULT_SLOW_THRESHOLD_MS
      requests = requests.slow(@slow_threshold_ms) if params[:slow] == "true"
      requests = requests.by_path(params[:path]) if params[:path].present?
      requests = requests.by_method(params[:method]) if params[:method].present?

      @requests = requests.page(params[:page])
    end

    def show
      @request = ApiRequest.find(params[:id])
    end
  end
end
