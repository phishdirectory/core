# frozen_string_literal: true

module Phish
  # PhishDestroy Destroylist Feed
  # https://github.com/phishdestroy/destroylist
  #
  # The destroylist provides a JSON array of phishing domains
  # curated and updated in real-time by PhishDestroy.
  #
  class PhishdestroyService < BaseService
    FEED_URL = "https://raw.githubusercontent.com/phishdestroy/destroylist/main/list.json"

    rate_limit :minute, requests: 10, period: 1.minute
    rate_limit :daily, requests: 100, period: 1.day

    def check_domain(domain)
      normalized = normalize_domain(domain)
      log_info("Checking domain against PhishDestroy: #{normalized}")

      check_local_cache(normalized)
    end

    def sync_feed
      log_info("Syncing PhishDestroy feed...")

      with_rate_limit do
        process_feed(get(connection(accept: "text/plain"), FEED_URL))
      end
    end

    private

    def process_feed(body)
      domains = body.is_a?(String) ? JSON.parse(body) : body
      unless domains.is_a?(Array)
        return { success: false, error: "Invalid feed format: expected array" }
      end

      imported_domains = 0
      domains_seen = Set.new

      domains.each do |domain|
        next unless domain.is_a?(String)

        domain = normalize_domain(domain)
        next if domain.blank? || !domains_seen.add?(domain)

        cache_domain(domain)
        import_domain(domain)
        imported_domains += 1
      end

      log_info("PhishDestroy sync: #{imported_domains} domains")
      { success: true, domains: imported_domains }
    rescue JSON::ParserError => e
      log_error("Failed to parse PhishDestroy feed JSON", e)
      { success: false, error: "Invalid JSON: #{e.message}" }
    end

    def check_local_cache(domain)
      return nil unless Rails.cache.exist?(domain_cache_key(domain))

      build_result(
        verdict: "phishing",
        confidence: 0.95,
        details: { source: "phishdestroy", cached: true }
      )
    end

    def cache_domain(domain)
      Rails.cache.write(domain_cache_key(domain), true, expires_in: 24.hours)
    end

    def domain_cache_key(domain)
      "phishdestroy:domain:#{domain.downcase}"
    end
  end
end
