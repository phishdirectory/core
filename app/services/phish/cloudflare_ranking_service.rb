# frozen_string_literal: true

module Phish
  # Cloudflare Radar domain ranking
  # https://developers.cloudflare.com/api/resources/radar/subresources/ranking/subresources/domain/methods/get/
  #
  # Radar ranks the domains most queried through the 1.1.1.1 resolver. This is a
  # popularity signal, not a threat feed. A domain in the top few thousand is
  # almost always a real site with real users. A domain that is absent tells you
  # nothing at all, because most of the internet is absent.
  #
  # This class is deliberately not registered in ServiceFactory. It returns a
  # signal hash, not a verdict, and CloudflareRadarService folds it into its own
  # confidence. Registered as a vendor, a popularity score would cast a "clean"
  # vote, and Scoring lets any non-authoritative clean vote block a lone
  # authoritative phishing hit. A popular domain is exactly the kind of target
  # that gets compromised, so that vote would work against us at the worst
  # moment.
  class CloudflareRankingService < BaseService
    BASE_URL = "https://api.cloudflare.com/client/v4/"

    # Cloudflare allows 1200 requests per five minutes across the whole v4 API.
    # These limits stay well under it, because the same token also pays for the
    # URL Scanner calls in CloudflareRadarService.
    rate_limit :minute, requests: 120,    period: 1.minute
    rate_limit :daily,  requests: 20_000, period: 1.day

    # Radar recomputes rankings once a day. A shorter TTL only spends quota to
    # re-read the same number.
    CACHE_TTL = 1.day

    # This lookup is enrichment on top of a scan, so it must not spend the
    # aggregator's budget waiting.
    TIMEOUT = 10

    # Upper bound of each popularity tier, by rank.
    TIER_LIMITS = {
      "top" => 1_000,
      "high" => 100_000,
      "moderate" => 1_000_000
    }.freeze

    # Radar writes buckets as words, for example "top 200 thousand".
    BUCKET_MULTIPLIERS = {
      "thousand" => 1_000,
      "million" => 1_000_000
    }.freeze

    # Returns a signal hash for the domain, or nil when the domain is unusable.
    def lookup(domain)
      normalized = normalize_domain(domain)
      return nil if normalized.blank?

      cached = Rails.cache.read(ranking_cache_key(normalized))
      return cached unless cached.nil?

      signal = with_rate_limit { fetch_ranking(normalized) }
      Rails.cache.write(ranking_cache_key(normalized), signal, expires_in: CACHE_TTL)
      signal
    end

    protected

    # One Cloudflare token serves this service and CloudflareRadarService.
    def credentials = Rails.application.credentials.cloudflare || {}

    private

    def api_connection
      token = credentials[:api_token].presence
      raise AuthenticationError, "Cloudflare API token not configured" unless token

      connection(base_url: BASE_URL, timeout: TIMEOUT, headers: { "Authorization" => "Bearer #{token}" })
    end

    # Radar answers 404 for a domain it has never ranked, which is the common
    # case rather than an error.
    def fetch_ranking(domain)
      body = get(api_connection, "radar/ranking/domain/#{CGI.escape(domain)}")
      parse_ranking(body, domain)
    rescue NotFoundError
      unranked(domain)
    end

    def parse_ranking(body, domain)
      details = body.is_a?(Hash) ? body.dig("result", "details_0") : nil
      return unranked(domain) if details.blank?

      rank = details["rank"]
      bucket = details["bucket"]
      position = rank || bucket_size(bucket)

      {
        domain: domain,
        ranked: position.present?,
        rank: rank,
        bucket: bucket,
        tier: tier_for(position),
        categories: category_names(details["categories"])
      }
    end

    def unranked(domain)
      { domain: domain, ranked: false, rank: nil, bucket: nil, tier: nil, categories: [] }
    end

    # Radar gives an exact rank for the top domains and a bucket for the rest,
    # so the bucket has to stand in for a rank when there is no rank.
    def bucket_size(bucket)
      match = bucket.to_s.downcase.match(/(\d[\d,]*)\s*(thousand|million)?/)
      return nil unless match

      match[1].delete(",").to_i * (BUCKET_MULTIPLIERS[match[2]] || 1)
    end

    def tier_for(position)
      return nil if position.blank?

      TIER_LIMITS.each { |tier, limit| return tier if position <= limit }
      "low"
    end

    def category_names(raw)
      Array(raw).filter_map { |entry| entry.is_a?(Hash) ? entry["name"] : entry }
    end

    def ranking_cache_key(domain)
      "cloudflare_ranking:domain:#{Digest::SHA256.hexdigest(domain)}"
    end
  end
end
