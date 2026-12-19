# frozen_string_literal: true

module Phish
  # A link a person can open to see what one vendor said about a value.
  #
  # An "exact" link opens the scan the vendor ran for us, from a link or a
  # scan id in its answer. A "lookup" link opens the vendor's public page for
  # the domain, which may show a different scan than ours. The public case
  # page names the two differently, so a lookup never passes for our scan.
  class EvidenceLink
    DIRECT_URL_KEYS = %w[result_url report_url permalink].freeze
    REFERENCE_KEYS = %w[uuid scan_id analysis_id reference].freeze

    # A link in a vendor's answer is its scan only on the vendor's own site.
    # A page anyone can submit to could otherwise put any link on our page.
    SERVICE_HOSTS = {
      "urlscan" => "urlscan.io",
      "virustotal" => "virustotal.com",
      "urldna" => "urldna.io",
      "hybrid_analysis" => "hybrid-analysis.com"
    }.freeze

    # Returns { reference:, url:, link_kind: } without the blank keys, or nil
    # when there is nothing to link to.
    def self.for(service:, details: nil, domain: nil, url: nil)
      details = details.respond_to?(:to_h) ? details.to_h.stringify_keys : {}
      domain = domain.presence || host_of(url)
      reference = REFERENCE_KEYS.lazy.filter_map { |key| details[key].presence&.to_s }.first

      link, kind =
        if (exact = exact_url(service.to_s, details, reference))
          [ exact, "exact" ]
        elsif (lookup = lookup_url(service.to_s, domain, url))
          [ lookup, "lookup" ]
        end

      { reference: reference, url: link, link_kind: kind }.compact.presence
    end

    def self.exact_url(service, details, reference)
      direct = DIRECT_URL_KEYS.lazy.filter_map { |key| web_url(details[key], SERVICE_HOSTS[service]) }.first
      return direct if direct

      "https://urlscan.io/result/#{CGI.escape(reference)}/" if service == "urlscan" && reference
    end

    # Only vendors with a lookup page that anyone can open.
    def self.lookup_url(service, domain, url)
      return if domain.blank?

      escaped = CGI.escape(domain)

      case service
      when "virustotal" then "https://www.virustotal.com/gui/domain/#{escaped}"
      when "google_safe_browsing"
        "https://transparencyreport.google.com/safe-browsing/search?url=#{CGI.escape(url.presence || domain)}"
      when "urlscan" then "https://urlscan.io/search/##{escaped}"
      when "fish_fish" then "https://api.fishfish.gg/v1/domains/#{escaped}"
      when "sinking_yachts" then "https://phish.sinking.yachts/v2/check/#{escaped}"
      when "walshy" then "https://api.walshy.dev/check/domain/#{escaped}"
      when "pulsedive" then "https://pulsedive.com/indicator/?ioc=#{escaped}"
      when "otx" then "https://otx.alienvault.com/indicator/domain/#{escaped}"
      end
    end

    def self.web_url(value, service_host)
      return if service_host.nil?

      uri = URI.parse(value.to_s)
      host = uri.host.to_s.downcase
      value.to_s if uri.is_a?(URI::HTTP) && (host == service_host || host.end_with?(".#{service_host}"))
    rescue URI::InvalidURIError
      nil
    end

    def self.host_of(url)
      URI.parse(url.to_s).host.presence if url.present?
    rescue URI::InvalidURIError
      nil
    end

    private_class_method :exact_url, :lookup_url, :web_url, :host_of
  end
end
