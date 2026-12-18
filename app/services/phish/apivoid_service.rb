# frozen_string_literal: true

module Phish
  # APIVoid v2, the API behind URLVoid
  # https://docs.apivoid.com/
  #
  #   check_domain: POST /v2/domain-reputation (1 credit). About 40 blocklist
  #                 engines and host heuristics, the same scan urlvoid.com shows.
  #   check_url:    POST /v2/url-reputation (5 credits). Fetches the page, runs
  #                 APIVoid's phishing rules on it and adds the domain scan.
  #
  # Both answer with risk_score.result, "a number between 0 (safe) and 100
  # (dangerous)". The docs give no thresholds, so the ones below are ours.
  #
  # Errors (https://docs.apivoid.com/errors/) come as { "error": "..." } with a
  # 4xx or 5xx status. A failed request costs no credits.
  #
  # APIVoid bills per credit, so this service is not in
  # AggregatorService::DEFAULT_SERVICES. It is registered in ServiceFactory and
  # is meant to be called on demand, the same way urlDNA is. Results are cached.
  #
  class ApivoidService < BaseService
    BASE_URL = "https://api.apivoid.com/v2/"

    # The URL scan fetches the page and "can take up to 60 seconds". The docs
    # ask for a client timeout of at least 90. AggregatorService gives every
    # vendor 35 seconds (OVERALL_TIMEOUT) and then kills the call, so call
    # check_url directly, from a job, not through the aggregator.
    URL_TIMEOUT = 90

    CACHE_TTL = 12.hours

    # The docs give no thresholds for risk_score, so these are ours. A high
    # score is phishing only with evidence behind it: a blocklist hit, or a
    # match of APIVoid's phishing rules. Host heuristics alone (dashes, a
    # young domain, an abused TLD) can push the score up, so a high score with
    # no hit is suspicious.
    PHISHING_RISK = 70
    SUSPICIOUS_RISK = 30

    # A blocklist miss is weak evidence: a new phishing domain is on no list
    # yet. A clean answer therefore never counts for much.
    CLEAN_CONFIDENCE = 0.5
    # APIVoid's phishing rules matched the page content.
    PHISHING_HEURISTIC_CONFIDENCE = 0.8
    # A blocklist hit with a low risk score is still a warning, so it keeps a
    # confidence above the aggregator's default 0.3 floor.
    MIN_SUSPICIOUS_CONFIDENCE = 0.35

    def check_domain(domain)
      host = normalize_domain(domain)
      log_info("Checking domain: #{host}")

      cached(:domain, host) do
        response = request("domain-reputation", { host: host })
        parse(response, kind: :domain, value: host, blacklist: response["blacklists"])
      end
    end

    def check_url(url)
      normalized = normalize_url(url)
      log_info("Checking URL: #{normalized}")

      cached(:url, normalized) do
        response = request("url-reputation", { url: normalized }, timeout: URL_TIMEOUT)
        parse(response, kind: :url, value: normalized, blacklist: response["domain_blacklist"])
      end
    end

    private

    # Always a Hash, so an unexpected body reads as no answer.
    def request(path, body, timeout: HttpClient::DEFAULT_TIMEOUT)
      conn = connection(base_url: BASE_URL, timeout: timeout, headers: { "X-API-Key" => api_key! })
      response = ensure_hash_response(post(conn, path, body))
      response.is_a?(Hash) ? response : {}
    end

    def parse(response, kind:, value:, blacklist:)
      blacklist = {} unless blacklist.is_a?(Hash)
      checks = response["security_checks"].is_a?(Hash) ? response["security_checks"] : {}
      risk = risk_score(response)
      detections = blacklist["detections"].is_a?(Integer) ? blacklist["detections"] : 0
      phishing_heuristic = checks["is_phishing_heuristic"] == true
      listed = detections.positive? || checks["is_domain_blacklisted"] == true

      verdict, confidence = classify(risk, listed, phishing_heuristic)

      build_result(
        verdict: verdict,
        confidence: confidence,
        details: {
          kind => value,
          risk_score: risk,
          detections: detections,
          engines_count: blacklist["engines_count"],
          detected_by: detected_engines(blacklist),
          phishing_heuristic: phishing_heuristic,
          source: "apivoid"
        }.compact
      )
    end

    def classify(risk, listed, phishing_heuristic)
      if phishing_heuristic
        [ "phishing", [ (risk || 0) / 100.0, PHISHING_HEURISTIC_CONFIDENCE ].max.round(2) ]
      elsif risk.nil?
        [ "unknown", 0.0 ]
      elsif risk >= PHISHING_RISK && listed
        [ "phishing", (risk / 100.0).round(2) ]
      elsif risk >= SUSPICIOUS_RISK || listed
        [ "suspicious", [ risk / 100.0, MIN_SUSPICIOUS_CONFIDENCE ].max.round(2) ]
      else
        [ "clean", CLEAN_CONFIDENCE ]
      end
    end

    # nil when the score is missing or is not a number, so an unexpected
    # payload reads as no answer rather than as a safe one.
    def risk_score(response)
      value = response.dig("risk_score", "result") if response["risk_score"].is_a?(Hash)
      value.is_a?(Numeric) ? value.clamp(0, 100) : nil
    end

    def detected_engines(blacklist)
      engines = blacklist["engines"]
      engines = engines.values if engines.is_a?(Hash)
      return [] unless engines.is_a?(Array)

      engines.filter_map { |engine| engine["name"] if engine.is_a?(Hash) && engine["detected"] == true }
    end

    # An unknown is no answer (an empty or broken body), so it is not kept:
    # the next check asks again.
    def cached(kind, value)
      key = "apivoid:#{kind}:#{Digest::SHA256.hexdigest(value)}"
      cached = Rails.cache.read(key)
      return cached if cached

      result = yield
      Rails.cache.write(key, result, expires_in: CACHE_TTL) unless result[:verdict] == "unknown"
      result
    end
  end
end
