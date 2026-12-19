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
      "otx" => [ "otx", "alienvault" ]
    }.freeze

    def deliver
      handler = abuse_contact.handler_in(HANDLERS) || "generic"
      log_info("Submitting #{handler} report to #{abuse_contact.name}")

      reference = with_error_handling { send("submit_#{handler}") }
      submission.update!(submission_reference: reference.to_s) if reference.present?

      :sent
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
      raise ServiceError, "#{abuse_contact.name} API key not configured" if key.blank?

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
      raise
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
      raise ServiceError, "Cloudflare account_id not configured" if account_id.blank?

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

      raise ServiceError, "Cloudflare rejected report: #{cloudflare_errors(response)}" if response.is_a?(Hash) && response["success"] == false

      cloudflare_report_id(response)
    end

    # A token of its own wins, because the scanner token in credentials does
    # not usually carry the Trust and Safety permission.
    def cloudflare_abuse_token
      token = abuse_contact.api_key.presence ||
              cloudflare_credentials[:abuse_api_token].presence ||
              cloudflare_credentials[:api_token]
      raise ServiceError, "Cloudflare abuse API token not configured" if token.blank?

      token
    end

    def cloudflare_credentials
      Rails.application.credentials.cloudflare || {}
    end

    def cloudflare_report_id(response)
      return unless response.is_a?(Hash)

      result = response["result"]
      result.is_a?(Hash) ? result.values_at("id", "report_id", "abuse_rand").compact_blank.first : result.presence
    end

    def cloudflare_errors(response)
      Array(response["errors"]).map { |error| error.is_a?(Hash) ? error["message"] : error }.compact.join(", ").presence || "unknown error"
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

    # FishFish takes community reports through Lilly's yuri bot.
    def submit_fishfish
      if payload.domain.present? && domain_already_on_fishfish?(payload.domain)
        log_info("Domain #{payload.domain} already on FishFish list, skipping Yuri submission")
        submission.record_response!(status_code: 200, body: { skipped: true, reason: "already_on_fishfish" })
        return nil
      end

      # Yuri takes the key bare, with no Bearer prefix.
      conn = connection(base_url: "https://yuri.bots.lostluma.dev", headers: { "Authorization" => api_key_for(:yuri, :fishfish) })
      response = post(conn, "/phish/report", {
        thread: "Phish.Directory Automation",
        url: payload.target_url,
        reason: yuri_reason
      })

      # A report yuri does not accept (already known, or protected) still
      # reached FishFish, so it counts as sent.
      log_info("FishFish report not accepted: #{response['reason']}") unless response.is_a?(Hash) && response["accepted"]
      nil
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
      raise ServiceError, "OTX not configured" unless otx.configured?

      role = Phish::OtxService.role_for_classification(payload.classification)
      result = payload.url.present? ? otx.add_url(payload.url, role: role) : otx.add_domain(payload.domain, role: role)
      raise ServiceError, "OTX submission failed: #{result[:error]}" unless result[:success]

      submission.record_response!(status_code: 200, body: result)
      nil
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
