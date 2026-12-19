# frozen_string_literal: true

module Report
  # Who phish.directory is when it reports abuse: the names and addresses that
  # appear on every report, form and notification the pipeline sends.
  module Identity
    ORG = SiteIdentity::ORG
    CONTACT_NAME = "#{ORG} Automated Reporting"
    REPORTS_EMAIL = SiteIdentity.address("reports")
    SUPPORT_EMAIL = SiteIdentity::SUPPORT_EMAIL
    ABUSE_EMAIL = SiteIdentity::ABUSE_EMAIL
    SENDER_EMAIL = SiteIdentity.sender_address("reports")
    # Where an abuse desk tells us about an API it would rather get reports on.
    INTAKE_CHANNEL_EMAIL = SiteIdentity.address("jasper")

    # Replies to case_<id>@ this domain reach Report::CasesMailbox. The MX
    # record for it points at Postmark, see docs/inbound_email_setup.md.
    CASES_DOMAIN = "cases.#{SiteIdentity::DOMAIN}"

    def self.team_email
      Rails.application.credentials.dig(:reporting, :cc_email) || SiteIdentity.address("team")
    end
  end
end
