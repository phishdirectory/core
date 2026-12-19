# frozen_string_literal: true

module Report
  # Sends a report to a vendor API. Each vendor has its own handler; a
  # contact that matches none gets the generic REST handler.
  class ApiSubmissionService < DeliveryService
    # Handler => patterns in the contact name that select it.
    HANDLERS = {
      "cleandns" => [ "cleandns" ],
      "cloudflare" => [ "cloudflare" ],
      "google_safe_browsing" => [ "google safe" ],
      "phishtank" => [ "phishtank" ],
      "urlscan" => [ "urlscan" ],
      "fishfish" => [ "fishfish", "yuri" ],
      "phish_report" => [ "phish.report", "phish report" ],
      "otx" => [ "otx", "alienvault" ],
      "netcraft" => [ "netcraft" ],
      "spamhaus" => [ "spamhaus" ],
      "crdf" => [ "crdf" ],
      "chainpatrol" => [ "chainpatrol" ]
    }.freeze

    SPAMHAUS_URL = "https://submit.spamhaus.org/portal/api/v1/"

    # Vendors we report to only once we hold their key. Until then their
    # contacts are skipped, like a form with no handler. A missing key for
    # any other handler is a failure, so the team hears about it.
    OPTIONAL_HANDLERS = %w[spamhaus crdf chainpatrol].freeze

    class NotConfigured < ServiceError; end

    def deliver
      # A contact can pin "generic" in web_form_fields to keep its own
      # api_endpoint when its name also matches a vendor handler.
      handler = abuse_contact.handler_in(HANDLERS.merge("generic" => [])) || "generic"
      # A site FishFish already lists needs no scope check: nothing is sent.
      return :skipped if handler == "fishfish" && !already_on_fishfish? && out_of_fishfish_scope?

      log_info("Submitting #{handler} report to #{abuse_contact.name}")

      reference = with_error_handling { send("submit_#{handler}") }
      submission.update!(submission_reference: reference.to_s) if reference.present?

      :sent
    rescue NotConfigured => e
      raise unless OPTIONAL_HANDLERS.include?(handler)

      log_info("Skipping #{abuse_contact.name}: #{e.message}")
      :skipped
    end

    def permanently_failed(error)
      Report::TeamNotificationMailer.with(submission: submission, error: error.message).delivery_failure.deliver_later
    end

    # The statuses CleanDNS reports for a submission, or nil when there is
    # nothing to ask about yet.
    def cleandns_statuses
      return nil if submission.submission_reference.blank?

      conn = connection(base_url: Phish::CleandnsTldService::BASE_URL, headers: { "Authorization" => api_key_for(:cleandns) })
      Array(get(conn, "/v2/abuse/status/#{submission.submission_reference}")&.dig("status"))
    end

    private

    # The contact's own key wins over the one in credentials.
    def api_key_for(*providers)
      key = abuse_contact.api_key.presence ||
            providers.lazy.filter_map { |provider| Rails.application.credentials.dig(provider, :api_key) }.first
      raise NotConfigured, "#{abuse_contact.name} API key not configured" if key.blank?

      key
    end

    # Posts the report and keeps the vendor's answer on the submission, also
    # when the vendor turns it down.
    def post(conn, path, body = nil, &)
      response = conn.post(path, body, &)
      submission.record_response!(status_code: response.status, body: response.body)
      response.body
    rescue Faraday::Error => e
      submission.record_response!(status_code: e.response_status, body: e.response_body) if e.response
      # A refusal says why in its body: keep that as the error, so the team
      # reads "token lacks permission" and not only "403".
      raise unless e.is_a?(Faraday::ClientError) && !e.is_a?(Faraday::TooManyRequestsError)

      raise ServiceError, "#{abuse_contact.name} refused the report (#{e.response_status}): #{vendor_errors(e.response_body)}"
    end

    # The error text vendors put in a JSON body: Cloudflare's errors[].message,
    # or a message or error field.
    def vendor_errors(body)
      # raise_error runs before the JSON parser, so a refusal's body is
      # still a string here.
      body = JSON.parse(body) if body.is_a?(String)
      return body.to_s.truncate(300) unless body.is_a?(Hash)

      messages = Array(body["errors"] || body["details"]).map { |error| error.is_a?(Hash) ? error["message"] : error }
      messages << body["message"] if messages.empty?
      messages << body["error"] if messages.compact_blank.empty?
      messages.compact_blank.join(", ").presence || "no reason given"
    rescue JSON::ParserError
      body.to_s.truncate(300)
    end

    # Accepts trusted reporter reports in its X-ARF dialect and forwards them
    # to NetBeacon for domains it does not manage. Status is polled by
    # Report::CheckCleandnsStatusJob.
    def submit_cleandns
      conn = connection(base_url: Phish::CleandnsTldService::BASE_URL, headers: { "Authorization" => api_key_for(:cleandns) })
      response = post(conn, "/v2/abuse/report", Xarf::ReportGenerator.new.generate_cleandns_for_submission(submission))

      if response.is_a?(Hash) && response["failure"].to_i.positive?
        error = response["reports"]&.find { |report| report["error"] }&.dig("error")
        raise ServiceError, "CleanDNS rejected report: #{error}"
      end

      Report::CheckCleandnsStatusJob.set(wait: Report::CheckCleandnsStatusJob::INTERVAL).perform_later(submission.id)

      response.dig("reports", 0, "id") || response["id"] if response.is_a?(Hash)
    end

    # https://developers.cloudflare.com/api/abuse-reports/methods/create/
    #
    # Sent as our own account, so each report shows under "Submitted by your
    # account" in the dashboard. The token needs "Account > Trust and Safety:
    # Edit". The host learns who reported; the site owner, who here is the
    # phisher, does not.
    def submit_cloudflare
      account_id = cloudflare_credentials[:account_id]
      raise NotConfigured, "Cloudflare account_id not configured" if account_id.blank?

      conn = connection(base_url: Phish::CloudflareRadarService::BASE_URL, headers: { "Authorization" => "Bearer #{cloudflare_abuse_token}" })
      response = post(conn, "accounts/#{account_id}/abuse-reports/abuse_phishing", {
        act: "abuse_phishing",
        name: Report::Identity::ORG,
        company: Report::Identity::ORG,
        email: report_case.email_address,
        email2: report_case.email_address,
        urls: payload.target_url,
        justification: report_text.truncate(5000),
        host_notification: "send",
        owner_notification: "send-anon"
      })

      raise ServiceError, "Cloudflare rejected report: #{vendor_errors(response)}" if response.is_a?(Hash) && response["success"] == false

      # The report id is abuse_rand; result only says "success".
      response["abuse_rand"].presence if response.is_a?(Hash)
    end

    # The contact's own key wins over the account token in credentials, which
    # the Radar services use too.
    def cloudflare_abuse_token
      token = abuse_contact.api_key.presence || cloudflare_credentials[:api_token]
      raise NotConfigured, "Cloudflare API token not configured" if token.blank?

      token
    end

    def cloudflare_credentials
      Rails.application.credentials.cloudflare || {}
    end

    # https://developers.google.com/safe-browsing/v4/submission-api
    def submit_google_safe_browsing
      conn = connection(base_url: Phish::GoogleSafeBrowsingService::BASE_URL)
      response = post(conn, "threatHits?key=#{api_key_for(:google_safe_browsing)}", { submission: { uri: payload.target_url } })

      response["submissionId"] if response.is_a?(Hash)
    end

    # https://phishtank.org/api_info.php takes form-encoded data.
    def submit_phishtank
      conn = connection(
        base_url: "https://checkurl.phishtank.com",
        headers: { "Content-Type" => "application/x-www-form-urlencoded" }
      )
      api_key = api_key_for(:phishtank)

      response = post(conn, "/checkurl/") do |req|
        req.body = URI.encode_www_form(url: Base64.strict_encode64(payload.target_url), format: "json", app_key: api_key)
      end

      response.dig("results", "phish_id") if response.is_a?(Hash)
    end

    # https://urlscan.io/docs/api/
    def submit_urlscan
      conn = connection(base_url: Phish::UrlscanService::BASE_URL, headers: { "API-Key" => api_key_for(:urlscan) })
      response = post(conn, "scan/", {
        url: payload.target_url,
        visibility: "unlisted",
        tags: [ "phishing", Report::Identity::ORG, report_case.case_number ]
      })

      response["uuid"] if response.is_a?(Hash)
    end

    # The Discord thread yuri posts our reports in. Yuri opens a thread with
    # this name when it finds none, so a new name gives a new thread. The old
    # "Phish.Directory Automation" thread was archived, yuri did not look in
    # archived threads, and reports went to a private thread nobody saw.
    YURI_THREAD = "phish.directory"

    # Off until the Cloudflare token can run Workers AI. While it is off,
    # every report goes to FishFish as before.
    FISHFISH_SCOPE_FLAG = :fishfish_scope

    # FishFish takes community reports through Lilly's yuri bot.
    def submit_fishfish
      if already_on_fishfish?
        log_info("Domain #{payload.domain} already on FishFish list, skipping Yuri submission")
        submission.record_response!(status_code: 200, body: { skipped: true, reason: "already_on_fishfish" })
        return nil
      end

      # Yuri takes the key bare, with no Bearer prefix.
      conn = connection(base_url: "https://yuri.bots.lostluma.dev", headers: { "Authorization" => api_key_for(:yuri, :fishfish) })
      response = post(conn, "/phish/report", {
        thread: YURI_THREAD,
        url: payload.target_url,
        reason: yuri_reason
      })

      # A report yuri does not accept (already known, or protected) still
      # reached FishFish, so it counts as sent.
      log_info("FishFish report not accepted: #{response['reason']}") unless response.is_a?(Hash) && response["accepted"]
      nil
    end

    # FishFish reviews each report by hand and lists only what spreads on
    # Discord and communities like it, so a report outside that scope is
    # skipped. The answer is kept on the submission. When Clef cannot answer,
    # the error fails this attempt and the report waits for the next one: a
    # report nobody classified does not go.
    def out_of_fishfish_scope?
      return false unless Flipper.enabled?(FISHFISH_SCOPE_FLAG)

      scope = Report::FishfishScope.new(payload, logger: logger).check
      return false if scope.in_scope?

      log_info("Skipping #{abuse_contact.name}: #{payload.target_url} is out of scope (#{scope.target}, #{scope.probability.round(3)})")
      submission.record_response!(status_code: nil, body: { skipped: true, reason: "out_of_fishfish_scope", scope: scope.to_h })
      true
    rescue Phish::ClefService::NotConfigured => e
      raise ServiceError, "FishFish scope check failed: #{e.message}"
    rescue Phish::BaseService::AuthenticationError => e
      raise ServiceError, "FishFish scope check failed: #{e.message}. The Cloudflare token is not valid, or it needs Account > Workers AI: Read and Edit"
    end

    # Yuri shows this after "Reason:" in the FishFish review channel, where a
    # moderator reads it at a glance. The thread already says who sent it.
    def yuri_reason
      classification = (payload.classification.presence || "phishing").to_s.humanize
      flagged = payload.flagging_source_names
      flagged_by = flagged.any? ? flagged.to_sentence : Report::Identity::ORG

      [
        "#{classification}, #{payload.confidence_percent}% confidence",
        "Flagged by #{flagged_by}",
        ("Case #{payload.case_reference}: #{report_case.public_url}" if payload.case_reference.present?)
      ].compact.join(". ")
    end

    def already_on_fishfish?
      return @already_on_fishfish if defined?(@already_on_fishfish)

      @already_on_fishfish = payload.domain.present? && domain_already_on_fishfish?(payload.domain)
    end

    def domain_already_on_fishfish?(domain)
      result = Phish::FishFishService.new.check_domain(domain)
      result.present? && result[:verdict] == "phishing"
    rescue Phish::BaseService::ServiceError => e
      # When FishFish cannot answer, report anyway: a duplicate costs less
      # than a missed report.
      log_warn("Could not check FishFish for #{domain}", e)
      false
    end

    # https://phish.report/api/v0 opens a takedown case.
    def submit_phish_report
      conn = connection(base_url: "https://phish.report", headers: { "Authorization" => "Bearer #{api_key_for(:phish_report)}" })
      response = post(conn, "/api/v0/cases", { url: payload.target_url, ignore_duplicates: true })

      response["id"] if response.is_a?(Hash)
    end

    # Adds the indicator to our AlienVault OTX pulse.
    def submit_otx
      otx = Phish::OtxService.new(logger: logger)
      raise NotConfigured, "OTX not configured" unless otx.configured?

      role = Phish::OtxService.role_for_classification(payload.classification)
      result = payload.url.present? ? otx.add_url(payload.url, role: role) : otx.add_domain(payload.domain, role: role)
      raise ServiceError, "OTX submission failed: #{result[:error]}" unless result[:success]

      submission.record_response!(status_code: 200, body: result)
      nil
    end

    # https://report.netcraft.com/api/v3 takes reports without a key.
    def submit_netcraft
      conn = connection(base_url: "https://report.netcraft.com")
      response = post(conn, "/api/v3/report/urls", {
        email: report_case.email_address,
        reason: report_text.truncate(4000),
        urls: [ { url: payload.target_url } ]
      })

      response["uuid"] if response.is_a?(Hash)
    end

    # https://submit.spamhaus.org/api/ wants one of its own threat codes. A
    # duplicate answers 208, which still means Spamhaus has the report.
    def submit_spamhaus
      conn = connection(base_url: SPAMHAUS_URL, headers: { "Authorization" => "Bearer #{api_key_for(:spamhaus)}" })
      kind = payload.url.present? ? "url" : "domain"
      response = post(conn, "submissions/add/#{kind}", {
        threat_type: spamhaus_phishing_code(conn, kind),
        reason: report_text.truncate(3999),
        source: { object: kind == "url" ? payload.target_url : payload.domain }
      })

      response["id"] if response.is_a?(Hash)
    end

    def spamhaus_phishing_code(conn, kind)
      types = Array(get(conn, "lookup/threats-types"))
      match = types.find { |type| type["code"].to_s.include?("phish") && [ "*", kind ].include?(type["type"]) }
      raise ServiceError, "Spamhaus lists no phishing threat type for #{kind}" unless match

      match["code"]
    end

    # https://threatcenter.crdf.fr/api/doc/ (v2). The submission id is the
    # idempotency key, so a retry after a timeout cannot file twice.
    def submit_crdf
      conn = connection(
        base_url: "https://threatcenter.crdf.fr",
        headers: { "Authorization" => "Bearer #{api_key_for(:crdf)}", "Idempotency-Key" => "pd-#{submission.id}" }
      )
      response = post(conn, "/api/v2/submissions", { urls: [ payload.target_url ] })

      raise ServiceError, "CRDF rejected report: #{response['message']}" if response.is_a?(Hash) && response["error"]

      response.dig("data", "ref") if response.is_a?(Hash)
    end

    # https://chainpatrol.com/docs/external-api/creating-reports. The key
    # must have read and write access.
    def submit_chainpatrol
      conn = connection(base_url: "https://app.chainpatrol.io", headers: { "X-API-KEY" => api_key_for(:chainpatrol) })
      response = post(conn, "/api/v2/report/create", {
        title: "Phishing: #{payload.domain.presence || payload.target_url}".truncate(200),
        description: report_text,
        contactInfo: report_case.email_address,
        externalSubmissionLink: report_case.public_url,
        assets: [ { content: payload.target_url, status: "BLOCKED" } ]
      })

      response["id"] if response.is_a?(Hash)
    end

    # Any other REST endpoint, posted at api_endpoint. web_form_fields can set
    # "auth" (type header, bearer or query) and a "payload_mapping" of
    # body key => payload key.
    def submit_generic
      auth = abuse_contact.web_form_fields&.dig("auth") || {}
      api_key = abuse_contact.api_key
      conn = connection(base_url: abuse_contact.api_endpoint)

      case auth["type"]
      when "header" then conn.headers[auth["header_name"] || "Authorization"] = api_key
      when "query" then conn.params[auth["param_name"] || "api_key"] = api_key
      else conn.headers["Authorization"] = "Bearer #{api_key}"
      end

      response = post(conn, nil, generic_body)

      if response.is_a?(Hash)
        response.values_at("id", "reference", "ticket_id", "submission_id", "uuid", "case_id").compact_blank.first
      end
    end

    def generic_body
      mapping = abuse_contact.web_form_fields&.dig("payload_mapping")
      if mapping.present?
        # The stored payload has no case link: the link is read when the
        # report is sent, so a replaced link is never sent.
        return mapping.transform_values { |key| key.to_s == "case_url" ? report_case.public_url : payload[key] }
      end

      {
        url: payload.target_url,
        domain: payload.domain,
        source: Report::Identity::ORG,
        confidence: payload.confidence,
        classification: payload.classification,
        reference: payload.case_reference,
        evidence_url: report_case.public_url,
        detected_at: payload.detected_at
      }.compact
    end
  end
end
