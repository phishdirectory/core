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
  #   them to. Any person who is not one of our abuse contacts opens a
  #   Report::CaseDispute, which holds the case's new reports while the team
  #   reviews it.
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
    # CC'd on each) and Cloudflare's answers are not disputes.
    def dispute?(case_email)
      sender = case_email.from_address.to_s.strip.downcase
      return false if sender.blank? || automated?(sender)
      return false if own_address?(sender) || case_email.from_cloudflare?

      !Report::AbuseContact.where("LOWER(email) = ?", sender).exists?
    end

    def automated?(sender)
      auto_submitted = mail.header["Auto-Submitted"]&.value.to_s.strip.downcase
      return true if auto_submitted.present? && auto_submitted != "no"
      return true if AUTOMATED_PRECEDENCE.include?(mail.header["Precedence"]&.value.to_s.strip.downcase)
      return true if mail.header["X-Autoreply"].present? || mail.header["X-Autorespond"].present?

      sender.match?(AUTOMATED_SENDER)
    end

    def own_address?(sender)
      domain = sender.split("@").last.to_s
      domain == SiteIdentity::DOMAIN || domain.end_with?(".#{SiteIdentity::DOMAIN}")
    end

    # A new dispute tells the team and the sender. A second email from the
    # same sender joins the open dispute and tells the team only.
    def record_dispute(case_email)
      dispute, opened = Report::CaseDispute.open_or_continue!(@report_case, case_email)

      Report::TeamNotificationMailer.with(dispute: dispute, email: case_email, follow_up: !opened)
        .case_disputed
        .deliver_later
      Report::DisputeMailer.with(dispute: dispute, email: case_email).received.deliver_later if opened

      Rails.logger.info(
        "[Report::CasesMailbox] #{opened ? 'Opened' : 'Continued'} dispute #{dispute.public_id} for case #{@report_case.case_number}"
      )
    end

    def report_to_real_host(case_email)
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
