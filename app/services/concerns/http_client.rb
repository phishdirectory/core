# frozen_string_literal: true

require "faraday"

# The outbound HTTP client every vendor integration uses: one Faraday
# connection shape (timeouts, User-Agent, JSON, certificate handling) and one
# reading of a rate limit's Retry-After. Each service family keeps its own
# error classes and maps Faraday's errors onto them.
module HttpClient
  DEFAULT_TIMEOUT = 30
  DEFAULT_OPEN_TIMEOUT = 10

  # A vendor that rate limits without a usable Retry-After is asked again
  # after this long.
  DEFAULT_RETRY_AFTER = 60
  # Retrying sooner than this only spends another request on a refusal.
  MIN_RETRY_AFTER = 5

  module_function

  # Most vendors take JSON request bodies. Some (Hybrid Analysis, PhishTank)
  # only accept application/x-www-form-urlencoded, so they pass
  # request_encoding: :url_encoded.
  def connection(base_url: nil, timeout: DEFAULT_TIMEOUT, headers: {}, request_encoding: :json, accept: "application/json")
    Faraday.new(url: base_url) do |conn|
      configure(conn, timeout: timeout, open_timeout: DEFAULT_OPEN_TIMEOUT, accept: accept)
      headers.each { |key, value| conn.headers[key] = value }

      conn.request request_encoding
      # Matches "application/json; charset=utf-8" too.
      conn.response :json, content_type: /\bjson\b/
      conn.response :raise_error

      conn.adapter Faraday.default_adapter
    end
  end

  # For fetching a site rather than calling an API: the body stays the bytes
  # the site served, and a 4xx or 5xx is a response, not an error.
  # Redirects are not followed.
  def site_connection(timeout:, open_timeout:, accept: "*/*")
    Faraday.new do |conn|
      configure(conn, timeout: timeout, open_timeout: open_timeout, accept: accept)
      conn.adapter Faraday.default_adapter
    end
  end

  def configure(conn, timeout:, open_timeout:, accept:)
    conn.options.timeout = timeout
    conn.options.open_timeout = open_timeout

    conn.headers["User-Agent"] = PhishDirectory::USER_AGENT
    conn.headers["Accept"] = accept

    # Set per connection rather than by patching Net::HTTP for the whole
    # process, which would also change Postmark and Active Storage.
    conn.ssl.verify = true
    conn.ssl.cert_store = certificate_store
  end

  # Built once. OpenSSL 3 turns on CRL checking by default and the
  # distribution points are frequently unreachable, which turns a working
  # certificate into a connection failure. Peer verification stays on.
  def certificate_store
    @certificate_store ||= OpenSSL::X509::Store.new.tap(&:set_default_paths)
  end

  # Retry-After is either a number of seconds or an HTTP date (RFC 9110,
  # section 10.2.3).
  def retry_after_seconds(headers)
    headers ||= {}
    value = (headers["retry-after"] || headers["Retry-After"]).to_s.strip
    return DEFAULT_RETRY_AFTER if value.blank?
    return value.to_i if value.match?(/\A\d+\z/)

    (Time.httpdate(value) - Time.current).to_i.clamp(1, 3600)
  rescue ArgumentError
    DEFAULT_RETRY_AFTER
  end

  # How long to wait before asking a rate-limited vendor again.
  def retry_wait(retry_after)
    [ (retry_after || DEFAULT_RETRY_AFTER).to_i, MIN_RETRY_AFTER ].max.seconds
  end
end
