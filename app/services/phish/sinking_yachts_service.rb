# frozen_string_literal: true

module Phish
  # Sinking Yachts Phishing Domain Feed
  # https://phish.sinking.yachts/docs
  #
  # A curated, real-time phishing domain database. Uses polling
  # of the /v2/recent endpoint for incremental updates every 10 minutes.
  #
  class SinkingYachtsService < BaseService
    BASE_URL = "https://phish.sinking.yachts"

    # Sinking Yachts sets no rate limit (see the "Rate Limiting" section of
    # https://phish.sinking.yachts/docs), so this cap only keeps us polite.
    # It has no daily window: a daily cap of 1,000 stopped Sinking Yachts
    # answering checks on any busy day. The feed sync counts against its own
    # window (action :sync), so a burst of checks can never stop it.
    rate_limit :minute, requests: 30, period: 1.minute

    def check_domain(domain)
      normalized = normalize_domain(domain)
      log_info("Checking domain against Sinking Yachts: #{normalized}")

      cached_result = check_local_cache(normalized)
      return cached_result if cached_result

      with_rate_limit do
        conn = connection_with_identity
        response = get(conn, "/v2/check/#{normalized}")

        if response == true
          cache_domain(normalized)
          build_result(
            verdict: "phishing",
            confidence: 0.95,
            details: { source: "sinking_yachts", cached: false }
          )
        else
          nil # Not in database, let other services decide
        end
      end
    rescue NotFoundError
      nil
    end

    def check_url(url)
      normalized = normalize_url(url)
      uri = URI.parse(normalized)
      check_domain(uri.host)
    end

    # Full sync via HTTP (called once on initial setup or as fallback)
    def sync_all
      log_info("Syncing full Sinking Yachts domain list...")

      with_rate_limit(action: :sync) do
        conn = connection_with_identity
        response = get(conn, "/v2/all")
        process_full_list(response)
      end
    end

    # Sync recent changes via HTTP polling
    def sync_recent(seconds: 600)
      log_info("Syncing Sinking Yachts changes from last #{seconds}s...")

      with_rate_limit(action: :sync) do
        conn = connection_with_identity
        response = get(conn, "/v2/recent/#{seconds}")
        process_changes(response)
      end
    end

    private

    def connection_with_identity
      identity = Rails.application.credentials.dig(:sinking_yachts, :identity) || "phish.directory"

      connection(base_url: BASE_URL, headers: { "X-Identity" => identity })
    end

    def process_changes(changes)
      return { success: false, error: "Invalid response" } unless changes.is_a?(Array)

      added = 0
      removed = 0

      changes.each do |change|
        domains = change["domains"] || []
        case change["type"]
        when "add"
          domains.each do |domain|
            cache_domain(domain)
            import_domain(domain)
            added += 1
          end
        when "delete"
          domains.each do |domain|
            uncache_domain(domain)
            removed += 1
          end
        end
      end

      log_info("Sinking Yachts sync: #{added} added, #{removed} removed")
      { success: true, added: added, removed: removed }
    end

    def process_full_list(domains)
      return { success: false, error: "Invalid response" } unless domains.is_a?(Array)

      # Bump cache version to invalidate all old entries
      # (SolidCache doesn't support delete_matched)
      bump_cache_version!

      imported = 0
      domains.each do |domain|
        cache_domain(domain)
        import_domain(domain)
        imported += 1
      end

      log_info("Sinking Yachts full sync: #{imported} domains")
      { success: true, count: imported }
    end

    def check_local_cache(domain)
      return nil unless Rails.cache.exist?(cache_key_for(domain))

      build_result(
        verdict: "phishing",
        confidence: 0.95,
        details: { source: "sinking_yachts", cached: true }
      )
    end

    def cache_domain(domain)
      Rails.cache.write(cache_key_for(domain), true, expires_in: 1.week)
    end

    def uncache_domain(domain)
      Rails.cache.delete(cache_key_for(domain))
    end

    def cache_key_for(domain)
      "sinking_yachts:v#{cache_version}:domain:#{domain.downcase}"
    end

    def cache_version
      Rails.cache.fetch("sinking_yachts:cache_version") { 1 }
    end

    def bump_cache_version!
      new_version = cache_version + 1
      Rails.cache.write("sinking_yachts:cache_version", new_version, expires_in: 1.year)
      @cache_version = nil # Clear memoization
      log_info("Bumped cache version to #{new_version}")
    end
  end
end
