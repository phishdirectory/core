# frozen_string_literal: true

module Report
  # Faraday plumbing for the report services. Every HTTP failure leaves here
  # as a ServiceError, and a 429 as a RateLimitError that says how long to
  # wait.
  class BaseService
    include Report::Logging

    class ServiceError < StandardError; end
    class TimeoutError < ServiceError; end
    class RateLimitError < ServiceError
      attr_reader :retry_after

      def initialize(message, retry_after: nil)
        @retry_after = retry_after
        super(message)
      end
    end

    DEFAULT_TIMEOUT = 30
    DEFAULT_OPEN_TIMEOUT = 10
    DEFAULT_RETRY_AFTER = 60

    attr_reader :logger

    def initialize(logger: Rails.logger)
      @logger = logger
    end

    def service_name
      self.class.name.demodulize.underscore.delete_suffix("_service")
    end

    private

    def connection(base_url:, timeout: DEFAULT_TIMEOUT, headers: {})
      Faraday.new(url: base_url) do |conn|
        conn.options.timeout = timeout
        conn.options.open_timeout = DEFAULT_OPEN_TIMEOUT

        conn.headers["User-Agent"] = user_agent
        conn.headers["Accept"] = "application/json"
        headers.each { |key, value| conn.headers[key] = value }

        conn.request :json
        # Matches "application/json; charset=utf-8" too.
        conn.response :json, content_type: /\bjson\b/
        conn.response :raise_error
        conn.adapter Faraday.default_adapter
      end
    end

    def get(conn, path, params = {})
      with_error_handling { conn.get(path, params).body }
    end

    def with_error_handling
      yield
    rescue Faraday::TimeoutError => e
      log_error("Request timed out", e)
      raise TimeoutError, "Request to #{service_name} timed out"
    rescue Faraday::TooManyRequestsError => e
      retry_after = retry_after_seconds(e.response_headers)
      log_error("Rate limited (retry after #{retry_after}s)", e)
      raise RateLimitError.new("#{service_name} rate limit exceeded", retry_after: retry_after)
    rescue Faraday::Error => e
      log_error("Request failed", e)
      raise ServiceError, "#{service_name} error: #{e.response_status || e.message}"
    end

    def retry_after_seconds(headers)
      value = (headers || {})["retry-after"].to_s
      return DEFAULT_RETRY_AFTER if value.blank?
      return value.to_i if value.match?(/\A\d+\z/)

      (Time.httpdate(value) - Time.current).to_i.clamp(1, 3600)
    rescue ArgumentError
      DEFAULT_RETRY_AFTER
    end

    def user_agent
      "@phishdirectory/core/#{Report::Identity.version} (https://#{Report::Identity::ORG})"
    end
  end
end
