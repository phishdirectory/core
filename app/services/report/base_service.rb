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

    attr_reader :logger

    def initialize(logger: Rails.logger)
      @logger = logger
    end

    def service_name
      self.class.name.demodulize.underscore.delete_suffix("_service")
    end

    private

    def connection(base_url:, **options) = HttpClient.connection(base_url: base_url, **options)

    def get(conn, path, params = {})
      with_error_handling { conn.get(path, params).body }
    end

    def with_error_handling
      yield
    rescue Faraday::TimeoutError => e
      log_error("Request timed out", e)
      raise TimeoutError, "Request to #{service_name} timed out"
    rescue Faraday::TooManyRequestsError => e
      retry_after = HttpClient.retry_after_seconds(e.response_headers)
      log_error("Rate limited (retry after #{retry_after}s)", e)
      raise RateLimitError.new("#{service_name} rate limit exceeded", retry_after: retry_after)
    rescue Faraday::Error => e
      log_error("Request failed", e)
      raise ServiceError, "#{service_name} error: #{e.response_status || e.message}"
    end
  end
end
