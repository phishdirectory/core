# frozen_string_literal: true

require "faraday"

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

    DEFAULT_TIMEOUT = 30
    DEFAULT_OPEN_TIMEOUT = 10

    # Built once. OpenSSL 3 turns on CRL checking by default and the
    # distribution points are frequently unreachable, which turns a working
    # certificate into a connection failure. Peer verification stays on.
    def self.certificate_store
      @certificate_store ||= OpenSSL::X509::Store.new.tap(&:set_default_paths)
    end

    def self.user_agent
      "@phishdirectory/core/#{ENV.fetch('RELEASE_VERSION', '1.0.0')} (https://phish.directory)"
    end

    attr_reader :logger

    def initialize(logger: Rails.logger)
      @logger = logger
    end

    def service_name
      self.class.name.demodulize.underscore.sub("_service", "")
    end

    protected

    # Most vendors take JSON request bodies. Some (Hybrid Analysis) only accept
    # application/x-www-form-urlencoded and answer a JSON body with a 400, so
    # they pass request_encoding: :url_encoded.
    def connection(base_url: nil, timeout: DEFAULT_TIMEOUT, headers: {}, request_encoding: :json, accept: "application/json")
      Faraday.new(url: base_url) do |conn|
        conn.options.timeout = timeout
        conn.options.open_timeout = DEFAULT_OPEN_TIMEOUT

        conn.headers["User-Agent"] = self.class.user_agent
        conn.headers["Accept"] = accept
        headers.each { |key, value| conn.headers[key] = value }

        conn.request request_encoding
        conn.response :json, content_type: /\bjson$/
        conn.response :raise_error

        # Set per connection rather than by patching Net::HTTP for the whole
        # process, which would also change Postmark and Active Storage.
        conn.ssl.verify = true
        conn.ssl.cert_store = self.class.certificate_store

        conn.adapter Faraday.default_adapter
      end
    end

    def get(conn, path, params = {})
      with_error_handling do
        response = conn.get(path, params)
        response.body
      end
    end

    def post(conn, path, body = {})
      with_error_handling do
        response = conn.post(path, body)
        response.body
      end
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
    rescue StandardError => e
      log_error("Unexpected error", e)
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
        retry_after = extract_retry_after(error.response)
        log_error("Rate limited (retry after #{retry_after}s)", error)
        raise RateLimitError.new("#{service_name} rate limit exceeded", retry_after: retry_after)
      else
        log_error("Client error", error)
        raise ServiceError, "#{service_name} client error: #{status}"
      end
    end

    # Retry-After is either a number of seconds or an HTTP date.
    def extract_retry_after(response)
      headers = response[:headers] || {}
      retry_after = headers["retry-after"] || headers["Retry-After"]

      return 60 unless retry_after

      if retry_after.match?(/^\d+$/)
        retry_after.to_i
      else
        begin
          (Time.parse(retry_after) - Time.current).to_i.clamp(1, 3600)
        rescue ArgumentError
          60
        end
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
