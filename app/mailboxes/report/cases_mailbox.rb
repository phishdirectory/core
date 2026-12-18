# frozen_string_literal: true

module Report
  # Handles replies to the abuse reports of a case.
  #
  # Emails sent to case_xxx@cases.phish.directory are routed here by
  # ApplicationMailbox. The reply is kept on the case, matched to the
  # submission whose contact sent it, and read for signs of progress. A
  # Cloudflare reply names the real host behind the proxy, which then gets a
  # report of its own.
  #
  # See docs/inbound_email_setup.md for configuration details.
  class CasesMailbox < ApplicationMailbox
    # Contacts found this way are the host itself, so they go first.
    DISCOVERED_HOST_PRIORITY = 5

    before_processing :find_case

    def process
      submission = related_submission
      case_email = Report::CaseEmail.create_from_inbound!(
        case_record: @report_case,
        submission: submission,
        inbound_email: inbound_email
      )

      @report_case.update_activity!
      submission&.progress!(Report::Submission.stage_in([ case_email.subject, case_email.body_text ]))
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
