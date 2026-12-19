# frozen_string_literal: true

module Report
  # Handles email to the address of a case.
  #
  # Emails sent to case_xxx@cases.phish.directory are routed here by
  # ApplicationMailbox, and every one is kept on the case. Two kinds of
  # people write to it:
  #
  # - Abuse desks reply to our reports. The reply is matched to the
  #   submission whose contact sent it and read for signs of progress. A
  #   Cloudflare reply names the real host behind the proxy, which then gets
  #   a report of its own.
  # - Site owners dispute the classification, as the evidence page tells
  #   them to. Any person who is not one of our abuse desks opens a
  #   Report::CaseDispute for the team to review.
  #
  # See docs/inbound_email_setup.md for configuration details.
  class CasesMailbox < ApplicationMailbox
    # Contacts found this way are the host itself, so they go first.
    DISCOVERED_HOST_PRIORITY = 5

    # Mail that no person wrote: auto-replies, ticket systems, bounces. It is
    # kept on the case, but it never opens a dispute and never gets a reply,
    # so two robots cannot answer each other forever.
    AUTOMATED_PRECEDENCE = %w[bulk junk list auto_reply].freeze
    AUTOMATED_SENDER = /\A(mailer-daemon|postmaster|no-?reply|do-?not-?reply)[+@]/i

    # Dispute emails from unverified senders a case may send the team in a
    # day. A new dispute from a verified sender always reaches the team, so
    # forged mail cannot mute a real dispute.
    TEAM_ALERT_LIMIT = 10

    # Open disputes a case may have. Past this, mail is kept on the case but
    # opens no dispute, so forged senders cannot fill the case page.
    MAX_OPEN_DISPUTES = 20

    # Shared mail and hosting domains. A contact of the case on one of them
    # says nothing about other senders on it.
    SHARED_DOMAINS = %w[
      gmail.com googlemail.com google.com outlook.com hotmail.com live.com msn.com microsoft.com
      yahoo.com ymail.com aol.com icloud.com me.com mac.com proton.me protonmail.com pm.me
      gmx.com gmx.net mail.com yandex.com yandex.ru zoho.com qq.com 163.com fastmail.com
    ].freeze

    before_processing :find_case

    def process
      submission = related_submission
      case_email = Report::CaseEmail.create_from_inbound!(
        case_record: @report_case,
        submission: submission,
        inbound_email: inbound_email
      )

      @report_case.update_activity!

      if submission
        submission.progress!(Report::Submission.stage_in([ case_email.subject, case_email.body_text ]))
      elsif dispute?(case_email)
        record_dispute(case_email)
      end

      report_to_real_host(case_email)

      Rails.logger.info("[Report::CasesMailbox] Recorded email #{case_email.public_id} for case #{@report_case.case_number}")
    end

    private

    def find_case
      @report_case = Report::Case.find_by_address(mail.to)

      unless @report_case
        Rails.logger.warn("[Report::CasesMailbox] No case for recipients: #{mail.to}")
        bounced!
      end
    end

    # The submission whose abuse contact sent this reply
    def related_submission
      sender = mail.from&.first&.downcase
      return nil if sender.blank?

      @report_case.submissions.joins(:abuse_contact).find_by("LOWER(report_abuse_contacts.email) = ?", sender)
    end

    # A person who is not an abuse desk we know: the site owner, or someone
    # speaking for them. Our own copies of the reports (the case address is
    # CC'd on each), Cloudflare's answers and mail from the domain of any
    # contact of the case are not disputes.
    def dispute?(case_email)
      sender = case_email.from_address.to_s.strip.downcase
      return false if sender.blank? || automated?(sender)
      return false if own_address?(sender) || case_email.from_cloudflare?
      return false if Report::AbuseContact.where("LOWER(email) = ?", sender).exists?
      return false if contact_domains.include?(registrable_domain(sender))

      # Past the cap, only senders who already have an open dispute add to it.
      open_disputes = @report_case.disputes.under_review
      open_disputes.count < MAX_OPEN_DISPUTES || open_disputes.exists?(from_address: sender)
    end

    def automated?(sender)
      auto_submitted = header_value("Auto-Submitted").downcase
      return true if auto_submitted.present? && auto_submitted != "no"
      return true if AUTOMATED_PRECEDENCE.include?(header_value("Precedence").downcase)
      return true if header_value("X-Autoreply").present? || header_value("X-Autorespond").present?

      sender.match?(AUTOMATED_SENDER)
    end

    def own_address?(sender)
      domain = sender.split("@").last.to_s
      domain == SiteIdentity::DOMAIN || domain.end_with?(".#{SiteIdentity::DOMAIN}")
    end

    # The domains the case's abuse desks write from: their email address, web
    # form and API. A desk we reported to by form often answers by mail.
    # Shared mail domains and the reported site's own domain are left out, so
    # an owner who writes from them still opens a dispute.
    def contact_domains
      own = registrable_domain(@report_case.domain_name.to_s)

      @report_case.abuse_contacts.flat_map { |contact|
        [
          contact.email.to_s.split("@").last,
          url_host(contact.web_form_url),
          url_host(contact.try(:api_endpoint))
        ]
      }.compact_blank.map { |host| registrable_domain(host) }.to_set - SHARED_DOMAINS - [ own ]
    end

    def url_host(url)
      URI.parse(url.to_s).host
    rescue URI::InvalidURIError
      nil
    end

    def registrable_domain(address)
      host = address.to_s.split("@").last.to_s.downcase
      PublicSuffix.domain(host) || host
    rescue PublicSuffix::Error
      host
    end

    # The From header can be forged. Postmark checks SPF for the envelope
    # sender and writes the result in Received-SPF, so the sender counts as
    # verified when SPF passed and the envelope sender has the same domain
    # as the From address.
    def sender_verified?(sender)
      spf = header_value("Received-SPF")
      return false unless spf.match?(/\A\s*pass\b/i)

      envelope = spf[/envelope-from=<?([^\s;>]+)/i, 1].to_s
      envelope.include?("@") && registrable_domain(envelope) == registrable_domain(sender)
    end

    # The first value of a header. A header that appears more than once
    # gives the top one, which the last server added.
    def header_value(name)
      field = mail.header[name]
      field = field.first if field.is_a?(Array)
      field&.value.to_s.strip
    end

    # A new dispute tells the team, and a verified sender gets an answer. A
    # later email from the same sender joins the dispute and tells the team
    # only. Past TEAM_ALERT_LIMIT dispute emails a day, only new disputes of
    # verified senders reach the team, so forged mail cannot fill its inbox.
    def record_dispute(case_email)
      sender = case_email.from_address.to_s.strip.downcase
      dispute, opened = Report::CaseDispute.open_or_continue!(@report_case, case_email, verified: sender_verified?(sender))

      if (opened && dispute.sender_verified?) || dispute_emails_today <= TEAM_ALERT_LIMIT
        Report::TeamNotificationMailer.with(dispute: dispute, email: case_email, follow_up: !opened)
          .case_disputed
          .deliver_later
      end
      Report::DisputeMailer.with(dispute: dispute, email: case_email).received.deliver_later if opened && dispute.sender_verified?

      Rails.logger.info(
        "[Report::CasesMailbox] #{opened ? 'Opened' : 'Continued'} dispute #{dispute.public_id} for case #{@report_case.case_number}"
      )
    end

    def dispute_emails_today
      @report_case.emails.direction_inbound.where.not(dispute_id: nil).where(created_at: 1.day.ago..).count
    end

    def report_to_real_host(case_email)
      # A dispute overturned the case, so the real host gets no report.
      return if @report_case.site_protected?

      hosting_info = case_email.extract_hosting_info
      return unless hosting_info

      contact = find_or_create_hosting_contact(hosting_info)
      return if contact.nil? || @report_case.submissions.exists?(abuse_contact: contact)

      submission = @report_case.add_submission!(
        contact,
        discovered_ip: hosting_info[:ip_address],
        discovered_via: "Cloudflare abuse response"
      )
      Report::SubmitReportJob.perform_later(submission.id)

      Rails.logger.info(
        "[Report::CasesMailbox] Cloudflare named #{contact.name} as the host for case #{@report_case.case_number}"
      )
    end

    def find_or_create_hosting_contact(hosting_info)
      email = hosting_info[:abuse_email]

      Report::AbuseContact.find_by(email: email) || Report::AbuseContact.create!(
        name: hosting_info[:hosting_provider].presence || email.split("@").last.split(".").first.titleize,
        contact_type: :hosting,
        method: :email,
        email: email,
        priority: DISCOVERED_HOST_PRIORITY,
        active: true,
        notes: "Auto-discovered from Cloudflare response on #{Time.current.strftime('%Y-%m-%d')}"
      )
    rescue ActiveRecord::RecordInvalid => e
      Rails.logger.error("[Report::CasesMailbox] Failed to create hosting contact: #{e.message}")
      nil
    end
  end
end
