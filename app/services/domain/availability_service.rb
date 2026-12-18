# frozen_string_literal: true

require "resolv"

module Domain
  # Whether a domain still resolves and answers HTTP, for tracking takedowns.
  # HTTPS is tried first, then plain HTTP. Any HTTP answer, a redirect
  # included, means the site is up, except a shared host's own answer that it
  # has no site at that name.
  class AvailabilityService
    DEFAULT_DNS_TIMEOUT = 5
    DEFAULT_HTTP_TIMEOUT = 10

    # Hosts that answer for every name under them, also names with no site.
    # A site that was deleted or suspended there still resolves and answers,
    # so the host's own error decides that the site is gone. A live site that
    # has no page at "/" answers with its own 404, which does not match.
    #
    # Netlify: a name with no site gets a plain-text 404. A live site's 404
    # is HTML. Vercel: the x-vercel-error header names the reason.
    VERCEL_GONE_ERRORS = %w[
      DEPLOYMENT_NOT_FOUND DEPLOYMENT_DELETED DEPLOYMENT_DISABLED DEPLOYMENT_BLOCKED DEPLOYMENT_PAUSED
    ].freeze

    SHARED_HOSTS = {
      "netlify.app" => ->(response) {
        response.status == 404 && response.headers["content-type"].to_s.start_with?("text/plain")
      },
      "vercel.app" => ->(response) { VERCEL_GONE_ERRORS.include?(response.headers["x-vercel-error"]) }
    }.freeze

    class << self
      def check(domain, dns_timeout: DEFAULT_DNS_TIMEOUT, http_timeout: DEFAULT_HTTP_TIMEOUT)
        new(domain, dns_timeout: dns_timeout, http_timeout: http_timeout).check
      end
    end

    def initialize(domain, dns_timeout: DEFAULT_DNS_TIMEOUT, http_timeout: DEFAULT_HTTP_TIMEOUT)
      @domain = Phish::Domain.normalize(domain)
      @dns_timeout = dns_timeout
      @http_timeout = http_timeout
    end

    def check
      dns_result = check_dns
      http_result = dns_result[:resolvable] ? check_http : { reachable: false, status: nil, error: "DNS not resolvable" }

      {
        domain: @domain,
        dns: dns_result,
        http: http_result,
        available: dns_result[:resolvable] && http_result[:reachable],
        checked_at: Time.current
      }
    end

    private

    def check_dns
      Timeout.timeout(@dns_timeout) do
        resolver = Resolv::DNS.new
        addresses = resolver.getaddresses(@domain)

        {
          resolvable: addresses.any?,
          addresses: addresses.map(&:to_s),
          error: nil
        }
      end
    rescue Resolv::ResolvError => e
      { resolvable: false, addresses: [], error: e.message }
    rescue Timeout::Error
      { resolvable: false, addresses: [], error: "DNS lookup timed out" }
    rescue StandardError => e
      { resolvable: false, addresses: [], error: e.message }
    end

    def check_http
      conn = HttpClient.site_connection(timeout: @http_timeout, open_timeout: 5)

      response = begin
        conn.head("https://#{@domain}")
      rescue Faraday::Error
        conn.head("http://#{@domain}")
      end

      if shared_host && SHARED_HOSTS.fetch(shared_host).call(response)
        return { reachable: false, status: response.status, error: "No site at this name on #{shared_host}" }
      end

      {
        reachable: response.status.between?(100, 599),
        status: response.status,
        error: nil
      }
    rescue Faraday::TimeoutError
      { reachable: false, status: nil, error: "HTTP request timed out" }
    rescue Faraday::ConnectionFailed => e
      { reachable: false, status: nil, error: "Connection failed: #{e.message}" }
    rescue StandardError => e
      { reachable: false, status: nil, error: e.message }
    end

    def shared_host
      SHARED_HOSTS.keys.find { |host| @domain.end_with?(".#{host}") }
    end
  end
end
