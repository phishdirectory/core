# frozen_string_literal: true

module Phish
  # What every vendor integration shares: an HTTP client with sane timeouts and
  # certificate handling, one error vocabulary, rate limiting and credentials.
  # A vendor implements check_domain, check_url, check_email or check_phone for
  # the kinds it understands and answers with #build_result.
  class BaseService
    include RateLimitable

    class ServiceError < StandardError; end
    class TimeoutError < ServiceError; end
    class AuthenticationError < ServiceError; end
    # The vendor has no record of the value, which is an answer rather than a failure.
    class NotFoundError < ServiceError; end
    class RateLimitError < ServiceError
      attr_reader :retry_after

      def initialize(message, retry_after: nil)
        @retry_after = retry_after
        super(message)
      end
    end

    # A vendor whose "clean" means "found nothing" rather than "known good"
    # sets this, so Scoring never lets that answer overrule a curated list.
    class_attribute :clean_means_no_finding, instance_writer: false, default: false

    attr_reader :logger

    def initialize(logger: Rails.logger)
      @logger = logger
    end

    def service_name
      self.class.name.demodulize.underscore.sub("_service", "")
    end

    protected

    def connection(base_url: nil, **options) = HttpClient.connection(base_url: base_url, **options)

    def get(conn, path, params = {})
      with_error_handling { conn.get(path, params).body }
    end

    def post(conn, path, body = {})
      with_error_handling { conn.post(path, body).body }
    end

    def with_error_handling
      yield
    rescue Faraday::TimeoutError => e
      log_error("Request timed out", e)
      raise TimeoutError, "Request to #{service_name} timed out"
    rescue Faraday::ClientError => e
      handle_client_error(e)
    rescue Faraday::ServerError => e
      log_error("Server error", e)
      raise ServiceError, "#{service_name} server error: #{e.response[:status]}"
    rescue Faraday::Error => e
      log_error("Request failed", e)
      raise ServiceError, "#{service_name} error: #{e.message}"
    end

    def handle_client_error(error)
      status = error.response[:status]

      case status
      when 401, 403
        log_error("Authentication failed", error)
        raise AuthenticationError, "#{service_name} authentication failed"
      when 404
        raise NotFoundError, "#{service_name} has no record"
      when 429
        retry_after = HttpClient.retry_after_seconds(error.response[:headers])
        log_error("Rate limited (retry after #{retry_after}s)", error)
        raise RateLimitError.new("#{service_name} rate limit exceeded", retry_after: retry_after)
      else
        log_error("Client error", error)
        raise ServiceError, "#{service_name} client error: #{status}"
      end
    end

    # Our own quota ran out before the request was made, which callers treat
    # the same as the vendor refusing it.
    def with_rate_limit(...)
      super
    rescue RateLimitable::RateLimitExceeded => e
      raise RateLimitError.new("#{service_name} rate limit exceeded", retry_after: e.retry_after)
    end

    def normalize_domain(value) = Phish::Domain.normalize(value)

    def normalize_url(value) = Phish::Url.normalize(value)

    def normalize_email(value) = Phish::Email.normalize(value)

    def normalize_phone(value) = Phish::PhoneNumber.normalize(value)

    def credentials = Rails.application.credentials.public_send(service_name) || {}

    def api_key = credentials[:api_key].presence

    def api_key!
      api_key || raise(AuthenticationError, "#{service_name} API key not configured")
    end

    # Some vendors answer with a JSON body labelled as text.
    def ensure_hash_response(response)
      return response if response.is_a?(Hash)

      JSON.parse(response.to_s)
    rescue JSON::ParserError
      log_error("Failed to parse response as JSON", StandardError.new(response.to_s.truncate(200)))
      {}
    end

    # Feeds list domains they have judged. A domain we have not judged yet gets
    # a check of its own. Returns true when a check was queued.
    def import_domain(value)
      record = Phish::Domain.find_or_create_for(value)
      return false unless record.verdict_id.nil?

      record.enqueue_check
      true
    rescue ActiveRecord::RecordInvalid
      false
    end

    def build_result(verdict:, confidence: nil, details: {})
      {
        service: service_name,
        verdict: verdict,
        confidence: confidence,
        details: details,
        checked_at: Time.current
      }
    end

    private

    def log_error(message, error)
      logger.error("[#{service_name}] #{message}: #{error.message}")
      logger.debug(error.backtrace&.first(5)&.join("\n")) if logger.debug?
    end

    def log_info(message)
      logger.info("[#{service_name}] #{message}")
    end
  end
end
