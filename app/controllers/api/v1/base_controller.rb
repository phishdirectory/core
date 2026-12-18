# frozen_string_literal: true

module Api
  module V1
    class BaseController < ActionController::API
      # Do not wrap the JSON body under a root key. Rails would infer the key
      # from the controller name, so Domain::DomainsController would set
      # params[:domain] to a Parameters hash and shadow the real scalar
      # parameter the action reads.
      wrap_parameters false

      # How stale users.last_api_activity_at may get before we write it again.
      API_ACTIVITY_THROTTLE = 5.minutes

      before_action :authenticate_request!
      before_action :require_user_agent!
      around_action :log_api_request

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

      # Log all API requests to unified api_requests table.
      #
      # The rescue below must stay inside write_api_request_log. If it also
      # covered the yield, every exception an action raises would be swallowed
      # here, the client would get an empty 200, and the rescue_from handlers
      # above would never run.
      def log_api_request
        start_time = Time.current

        begin
          yield
        rescue StandardError
          write_api_request_log(start_time, response_code: 500)
          raise
        end

        write_api_request_log(start_time)
      end

      def write_api_request_log(start_time, response_code: nil)
        return unless loggable_authenticatable

        duration_ms = ((Time.current - start_time) * 1000).round
        status = response_code || response.status

        # Track the user's last API activity, but not on every single request:
        # that is an extra UPDATE per call and the value is only read at day
        # granularity.
        touch_api_activity_throttled

        ApiRequest.create!(
          authenticatable: loggable_authenticatable,
          user: @current_user,
          request_path: request.path,
          request_method: request.method,
          ip_address: request.remote_ip,
          user_agent: request.user_agent,
          request_headers: filtered_request_headers.to_json,
          request_body: loggable_body(status) { truncated_request_body },
          response_code: status,
          response_body: loggable_body(status) { truncated_response_body },
          duration_ms: duration_ms,
          requested_at: start_time
        )
      rescue StandardError => e
        Rails.logger.error("[ApiRequestLog] Failed to log request: #{e.message}")
      end

      # Bodies are only worth keeping when something went wrong. Storing up to
      # 20KB of body on every successful call was the largest contributor to
      # the size of this table, and the rows were never read.
      def loggable_body(status)
        return nil if status.to_i < 400

        redact_sensitive_values(yield)
      end

      # config.filter_parameters governs the Rails logger, not this manual
      # write, so bodies reached the database unfiltered. That put plaintext
      # passwords from /identity/authenticate and freshly minted webhook
      # secrets into api_requests, where the admin UI rendered them verbatim.
      def redact_sensitive_values(body)
        return nil if body.blank?

        parsed = JSON.parse(body)
        parameter_filter.filter(parsed).to_json
      rescue JSON::ParserError
        # Not JSON, so we cannot tell a secret from any other substring.
        # Dropping it is the only safe option.
        "[unparseable body omitted]"
      end

      def parameter_filter
        @parameter_filter ||= ActiveSupport::ParameterFilter.new(
          Rails.application.config.filter_parameters
        )
      end

      def touch_api_activity_throttled
        return unless @current_user

        last_seen = @current_user.last_api_activity_at
        return if last_seen.present? && last_seen > API_ACTIVITY_THROTTLE.ago

        @current_user.touch_api_activity!
      end

      private

      def loggable_authenticatable
        @current_api_key || @current_service_key
      end

      def filtered_request_headers
        sensitive_headers = %w[authorization x-api-key cookie set-cookie]
        headers_hash = {}

        request.headers.each do |key, value|
          next unless key.start_with?("HTTP_") || %w[CONTENT_TYPE CONTENT_LENGTH].include?(key)

          header_name = key.sub(/^HTTP_/, "").tr("_", "-").downcase
          next if sensitive_headers.include?(header_name)

          headers_hash[header_name] = value
        end

        headers_hash
      end

      def truncated_request_body
        return nil if request.body.blank?

        # Rewind first. Parameter parsing has usually already read the stream
        # to EOF, so reading without rewinding returned an empty string and the
        # body was silently never captured.
        request.body.rewind
        body = request.body.read
        request.body.rewind
        body&.truncate(10_000)
      rescue StandardError
        nil
      end

      def truncated_response_body
        response.body.to_s.truncate(10_000)
      end
    end
  end
end
