# frozen_string_literal: true

module Phish
  # Cloudflare Radar URL Scanner
  # https://developers.cloudflare.com/radar/investigate/url-scanner/
  #
  # Radar browses the page in a real browser, then runs a phishing scanner over
  # the resulting DOM. The report carries an overall malicious verdict plus the
  # kind of phishing it found, which is the part this service cares about.
  #
  # The scan is asynchronous and Cloudflare suggests polling every 10 to 30
  # seconds. AggregatorService gives every vendor 35 seconds for the whole
  # check, so waiting for a fresh scan is not an option. The flow is:
  #
  #   1. Submit the URL.
  #   2. Cloudflare answers 409 when it scanned that URL recently, and includes
  #      the existing scan in the error body. That scan is the one we wanted,
  #      so the conflict is the good case rather than a failure.
  #   3. Read the report once. If it is not ready, answer "pending" with the
  #      scan id and do not cache that. PhishScanCollectJob reads the report
  #      later through #collect.
  #
  # Step 3 reads once rather than polling. A freshly submitted scan took 142
  # seconds to become readable when measured against the live API, so no poll
  # that fits in the 35 second budget will ever catch one, and waiting only
  # spends the budget. The single read is for the 409 case, where the existing
  # scan is usually finished already and comes back immediately.
  #
  # There is a /search endpoint, and an earlier version of this service used it
  # to find an existing scan before submitting. It was removed because it does
  # not work for this: against the live API it returns zero tasks even for a
  # domain whose scan exists and is readable by uuid.
  #
  # Scans are submitted as "Unlisted". The default is public, which would
  # publish every domain our users check to the public Radar scan list.
  class CloudflareRadarService < BaseService
    BASE_URL = "https://api.cloudflare.com/client/v4/"

    # Cloudflare does not document a URL Scanner request rate. These are
    # deliberately conservative, because this service runs on every check and
    # shares its token with CloudflareRankingService.
    # A clean report only says the scanner found nothing on the page it saw.
    self.clean_means_no_finding = true

    rate_limit :minute, requests: 30,    period: 1.minute
    rate_limit :daily,  requests: 2_000, period: 1.day

    CACHE_TTL = 12.hours

    # An existing scan older than this is no answer about the page today.
    MAX_SCAN_AGE = 24.hours

    # Submitting a URL that is already being scanned can block until the
    # default 30 second timeout, which would spend almost all of the
    # aggregator's budget on this one vendor. Failing fast costs nothing:
    # Cloudflare still queues the scan, so a later check finds it through the 409.
    TIMEOUT = 10

    PHISHING_CONFIDENCE = 0.9
    MALICIOUS_CONFIDENCE = 0.75

    # Confidence in a clean report, by the popularity tier of the domain. A
    # scanner that found nothing on a heavily used domain is more convincing
    # than one that found nothing on a domain nobody visits.
    CLEAN_CONFIDENCE = {
      "top" => 0.8,
      "high" => 0.7
    }.freeze
    DEFAULT_CLEAN_CONFIDENCE = 0.6

    def check_domain(domain)
      normalized = normalize_domain(domain)
      log_info("Checking domain: #{normalized}")

      scan("https://#{normalized}", kind: :domain, key: normalized)
    end

    def check_url(url)
      normalized = normalize_url(url)
      log_info("Checking URL: #{normalized}")

      scan(scan_target(normalized), kind: :url, key: normalized)
    end

    # Reads a scan that an earlier check left pending. This is the only way the
    # service gets a verdict for a value nobody checked before: Cloudflare stops
    # answering 409 for a fresh scan well before its report is readable.
    #
    # kind: "domain" or "url"; key: the value the scan was submitted for.
    # Returns nil while the scan is still not ready.
    def collect(scan_id:, kind:, key:)
      return nil if scan_id.blank?

      kind = kind.to_sym
      report = with_rate_limit { fetch_report(scan_id) }
      return nil if report.nil?

      result = build_scan_result(report, kind: kind, key: key, scan_id: scan_id)
      cache_decisive(kind, key, result)
      result
    end

    protected

    # One Cloudflare token serves this service and CloudflareRankingService.
    def credentials = Rails.application.credentials.cloudflare || {}

    # 409 on submit means the URL was scanned recently, and the body carries
    # that scan. Faraday's raise_error middleware runs before the JSON parser,
    # so the body here is still a string.
    def handle_client_error(error)
      return super unless error.response[:status] == 409

      body = error.response[:body]
      body.is_a?(String) ? JSON.parse(body) : body
    rescue JSON::ParserError
      nil
    end

    private

    def scan(url, kind:, key:)
      cached = Rails.cache.read(report_cache_key(kind, key))
      return cached if cached

      scan_id, report = with_rate_limit { resolve_report(url) }
      result = build_scan_result(report, kind: kind, key: key, scan_id: scan_id)

      cache_decisive(kind, key, result)

      result
    end

    # Returns the scan id and its report. The report is nil while the scan is
    # still running. Cloudflare takes no new scan while it answers 409, so an
    # existing scan older than MAX_SCAN_AGE gives neither: there is nothing
    # worth collecting, and a later check submits a fresh scan.
    def resolve_report(url)
      uuid = submit_scan(url)
      return [ nil, nil ] if uuid.blank?

      report = fetch_report(uuid)
      return [ nil, nil ] if report && stale?(report)

      [ uuid, report ]
    end

    def stale?(report)
      scanned_at = Time.zone.parse(report[:scanned_at].to_s)
      scanned_at.present? && scanned_at < MAX_SCAN_AGE.ago
    rescue ArgumentError
      false
    end

    # Only a report with a finding or a clean verdict is cached. A pending or
    # "unknown" report would hide the next real answer for the whole TTL.
    def cache_decisive(kind, key, result)
      return if result[:verdict] == "unknown"

      Rails.cache.write(report_cache_key(kind, key), result, expires_in: CACHE_TTL)
    end

    # User info, a query string or a fragment can hold a password, a magic
    # link or a reset token. The scanner's browser visit would use it up, and
    # Cloudflare would keep it. The path is still sent.
    def scan_target(url)
      url.split(/[?#]/, 2).first.sub(%r{\A([a-z][a-z0-9+.-]*://)[^/]*@}i, '\\1')
    end

    def query?(url) = url.to_s.split("#", 2).first.include?("?")

    # ===========================================
    # API calls
    # ===========================================

    # A new scan answers with a flat body whose "result" is the human-facing
    # Radar scan URL, not an object. A 409 lists the existing scan under
    # result.tasks.
    def submit_scan(url)
      body = post(scanner_connection, "#{scanner_path}/scan", { url: url, visibility: "Unlisted" })
      return nil unless body.is_a?(Hash)
      return body["uuid"] if body["uuid"].present?

      result = body["result"]
      return nil unless result.is_a?(Hash)

      uuid = result["uuid"] || Array(result["tasks"]).filter_map { |task| task["uuid"] if task.is_a?(Hash) }.first
      log_info("Scan already exists, reading it instead: #{uuid}") if result.key?("tasks")
      uuid
    end

    # 404 on the result endpoint means the scan is still running.
    def fetch_report(uuid)
      return nil if uuid.blank?

      normalize_report(get(scanner_connection, "#{scanner_path}/result/#{uuid}"), uuid: uuid)
    rescue NotFoundError
      nil
    end

    # ===========================================
    # Parsing
    # ===========================================

    def normalize_report(body, uuid:)
      report = if body.is_a?(Hash) && body.key?("verdicts")
                 body
      elsif body.is_a?(Hash)
                 body["result"]
      end
      return nil unless report.is_a?(Hash)

      processors = report.dig("meta", "processors") || {}
      overall = report.dig("verdicts", "overall") || {}

      {
        uuid: report.dig("task", "uuid") || uuid,
        url: report.dig("task", "url") || report.dig("page", "url"),
        malicious: overall["malicious"],
        has_verdicts: overall["hasVerdicts"],
        phishing: phishing_detections(processors),
        categories: category_names(processors["domainCategories"]),
        risks: url_risks(processors["urlCategories"]),
        scanned_at: report.dig("task", "time")
      }
    end

    # Every processor wraps its output in a "data" envelope on the live API,
    # so `phishing` reads {"data" => []} rather than []. Older documentation
    # shows a bare array, so accept both. Array({"data" => []}) is
    # [["data", []]], which is non-empty and would classify every site on the
    # internet as phishing.
    def processor_data(raw)
      return Array(raw["data"]) if raw.is_a?(Hash) && raw.key?("data")
      return [] if raw.is_a?(Hash)

      Array(raw)
    end

    # Cloudflare runs two phishing processors. Take a detection from either.
    def phishing_detections(processors)
      (processor_data(processors["phishing"]) + processor_data(processors["phishing_v2"])).compact.uniq
    end

    # domainCategories lists every hostname the page touched. Only the primary
    # one describes the site itself, and its categories sit under "content".
    def category_names(raw)
      entries = processor_data(raw)
      hosts = entries.select { |entry| entry.is_a?(Hash) && entry.key?("content") }

      if hosts.any?
        primary = hosts.find { |entry| entry["isPrimary"] } || hosts.first
        names_of(primary["content"])
      else
        names_of(entries)
      end
    end

    def url_risks(raw)
      processor_data(raw).flat_map { |entry| entry.is_a?(Hash) ? Array(entry["risks"]) : [] }.uniq
    end

    def names_of(raw)
      Array(raw).filter_map { |entry| entry.is_a?(Hash) ? entry["name"] : entry }.uniq
    end

    # ===========================================
    # Verdict
    # ===========================================

    # Popularity only describes a whole domain. A URL on a popular shared host
    # (sites.google.com, a link shortener) is exactly where phishing pages
    # live, so a URL never borrows its host's rank.
    def build_scan_result(report, kind:, key:, scan_id: nil)
      ranking = ranking_signal(key) if kind == :domain
      return build_pending_result(kind: kind, key: key, ranking: ranking, scan_id: scan_id) if report.nil?

      verdict, confidence = classify(report, ranking, decoy_possible: kind == :url && query?(key))
      uuid = report[:uuid] || scan_id

      build_result(
        verdict: verdict,
        confidence: confidence,
        details: {
          kind => key,
          scan_id: uuid,
          scan_url: radar_scan_url(uuid),
          scanned_url: report[:url],
          malicious: report[:malicious],
          has_verdicts: report[:has_verdicts],
          phishing: report[:phishing],
          categories: report[:categories],
          risks: report[:risks],
          scanned_at: report[:scanned_at],
          source: "cloudflare_radar"
        }.merge(ranking_details(ranking))
      )
    end

    # The phishing processor names the kind of phishing it recognized, so a
    # non-empty list is a direct detection. An overall malicious verdict with no
    # phishing detail covers malware and the rest, which is worth reporting but
    # is not a phishing finding.
    #
    # Popularity never lowers a positive detection. Compromised popular sites
    # are a normal way to serve phishing.
    #
    # A clean verdict needs hasVerdicts. The scanner reports malicious=false
    # for everything it has no opinion about, which is most of the internet.
    # A clean vote still counts in the weighted vote, so it has to be earned.
    #
    # A URL is scanned without its query. A kit can serve a decoy page to a
    # visit without its parameter, so a clean scan of such a URL is unknown.
    def classify(report, ranking, decoy_possible: false)
      if report[:phishing].any?
        [ "phishing", PHISHING_CONFIDENCE ]
      elsif report[:malicious]
        [ "suspicious", MALICIOUS_CONFIDENCE ]
      elsif report[:has_verdicts] && report[:malicious] == false && !decoy_possible
        [ "clean", CLEAN_CONFIDENCE.fetch(ranking&.dig(:tier), DEFAULT_CLEAN_CONFIDENCE) ]
      else
        [ "unknown", 0.0 ]
      end
    end

    # The scan id lets the record hand the scan to PhishScanCollectJob.
    def build_pending_result(kind:, key:, ranking:, scan_id: nil)
      build_result(
        verdict: "unknown",
        confidence: 0.0,
        details: {
          kind => key,
          status: "pending",
          scan_id: scan_id,
          source: "cloudflare_radar"
        }.merge(ranking_details(ranking))
      )
    end

    def ranking_details(ranking)
      return {} if ranking.nil?

      {
        rank: ranking[:rank],
        rank_bucket: ranking[:bucket],
        popularity_tier: ranking[:tier],
        radar_categories: ranking[:categories]
      }
    end

    # Popularity is enrichment. A failure here must never turn a usable scan
    # verdict into a failed vendor, so every error is swallowed, including
    # parse errors that happen outside BaseService#with_error_handling.
    def ranking_signal(host)
      return nil if host.blank?

      ranking_service.lookup(host)
    rescue StandardError => e
      log_info("Ranking lookup failed for #{host}: #{e.message}")
      nil
    end

    def ranking_service
      @ranking_service ||= CloudflareRankingService.new(logger: logger)
    end

    # ===========================================
    # Connection
    # ===========================================

    def scanner_connection
      raise AuthenticationError, "Cloudflare API token not configured" if credentials[:api_token].blank?
      raise AuthenticationError, "Cloudflare account ID not configured" if credentials[:account_id].blank?

      connection(
        base_url: BASE_URL,
        timeout: TIMEOUT,
        headers: { "Authorization" => "Bearer #{credentials[:api_token]}" }
      )
    end

    def scanner_path
      "accounts/#{credentials[:account_id]}/urlscanner/v2"
    end

    def radar_scan_url(uuid)
      "https://radar.cloudflare.com/scan/#{uuid}" if uuid.present?
    end

    def report_cache_key(kind, key)
      "cloudflare_radar:#{kind}:#{Digest::SHA256.hexdigest(key.to_s)}"
    end
  end
end
