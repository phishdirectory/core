# frozen_string_literal: true

require "nokogiri"

# Known link shorteners, and where one of their links leads.
#
# A shortened link hides the page it sends people to, and vendors rarely list
# the short link itself. A URL check expands the link first and checks the
# destination instead.
#
# Expansion follows redirects only while they stay on a shortener, so the
# destination is the first address outside one. We never request the
# destination itself: the phishing site does not see us, and the check does
# not depend on that site being up.
class Phish::LinkShortener
  HOSTS = %w[
    bit.ly bitly.com j.mp
    t.co
    tinyurl.com
    goo.gl
    ow.ly
    is.gd v.gd
    buff.ly
    rebrand.ly rb.gy
    cutt.ly
    shorturl.at
    t.ly
    tiny.cc
    bl.ink
    s.id
    lnkd.in
    dlvr.it
    qrco.de
    short.gy
    shorturl.com
    tiny.one
    urlz.fr
    clck.ru
    gg.gg
    x.co
    kurl.ru
    7ink.ru
    u.to
    n9.cl
    shorter.me
    go-link.ru
    surl.li
    e.vg
    dub.sh
    snl.ink
    snick.link
  ].to_set.freeze

  MAX_REDIRECTS = 5
  TIMEOUT = 5
  OPEN_TIMEOUT = 3
  # A check can run inside a web request (the dashboard, the public X-ARF
  # tool), so an expansion gives up after this long, however many hops are left.
  DEADLINE = 10

  # The outcome of an expansion. destination is nil when the link did not
  # lead off the shortener, and error says why.
  Expansion = Data.define(:destination, :hops, :error) do
    def expanded? = destination.present?
  end

  class << self
    def shortener?(host)
      host = host.to_s.downcase.delete_prefix("www.")
      HOSTS.include?(host)
    end

    def shortened?(url)
      shortener?(URI.parse(url.to_s).host)
    rescue URI::InvalidURIError
      false
    end

    # @return [Expansion]
    def expand(url, logger: Rails.logger)
      new(logger: logger).expand(url)
    end
  end

  def initialize(logger: Rails.logger)
    @logger = logger
  end

  def expand(url)
    current = url.to_s
    hops = [ current ]
    @deadline = now + DEADLINE

    MAX_REDIRECTS.times do
      return failure(hops, "gave up after #{DEADLINE} seconds") if remaining <= 0
      return failure(hops, "refusing to fetch internal address #{current}") if WebhookAddressPolicy.internal?(current)

      location = redirect_target(current)
      return failure(hops, "#{current} did not redirect") if location.nil?
      return failure(hops, "redirect loop at #{location}") if hops.include?(location)

      hops << location
      return Expansion.new(destination: location, hops: hops, error: nil) unless self.class.shortened?(location)

      current = location
    end

    failure(hops, "more than #{MAX_REDIRECTS} redirects")
  rescue Faraday::Error, URI::Error => e
    failure(hops, "could not fetch #{current}: #{e.message}")
  end

  private

  # The Location of a redirect response, absolute, or nil for anything else.
  # A shortener that answers 200 shows a preview, a warning or an error page.
  # Only TinyURL's preview names the destination in a form we can trust.
  def redirect_target(url)
    response = connection.get(url) do |request|
      request.options.timeout = [ TIMEOUT, remaining ].min
      request.options.open_timeout = [ OPEN_TIMEOUT, remaining ].min
    end
    location = (300..399).cover?(response.status) ? response.headers["location"] : preview_target(url, response)
    location = location.to_s.strip
    return nil if location.blank?

    target = URI.join(url, escape(location))
    target.is_a?(URI::HTTP) ? target.to_s : nil
  end

  # Shorteners pass the destination through as it was given, so a Location can
  # hold raw UTF-8, spaces, pipes, braces or a stray %, which URI will not parse.
  UNSAFE = /[^\x21-\x7e]|["<>\\^`{|}]|%(?![0-9A-Fa-f]{2})/n

  def escape(location)
    location.b.gsub(UNSAFE) { |char| format("%%%02X", char.ord) }
  end

  def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # Seconds left before the expansion gives up.
  def remaining = @deadline - now

  # TinyURL sends some links to a preview page instead of redirecting. The
  # page names the destination in one known link.
  def preview_target(url, response)
    uri = URI.parse(url)
    return nil unless response.status == 200 && uri.host.to_s.delete_prefix("www.") == "tinyurl.com" && uri.path.start_with?("/preview/")

    Nokogiri::HTML5(response.body.to_s).at_css("a#long-link")&.[]("href")
  end

  def failure(hops, error)
    @logger.info("[link_shortener] #{hops.first}: #{error}")
    Expansion.new(destination: nil, hops: hops, error: error)
  end

  # Redirects are followed here, not by middleware, so the address policy
  # sees every hop.
  def connection
    @connection ||= HttpClient.site_connection(timeout: TIMEOUT, open_timeout: OPEN_TIMEOUT)
  end
end
