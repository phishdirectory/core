# frozen_string_literal: true

module Report
  # Who phish.directory is when it reports abuse: the names and addresses that
  # appear on every report, form and notification the pipeline sends.
  module Identity
    ORG = "phish.directory"
    CONTACT_NAME = "phish.directory Automated Reporting"
    REPORTS_EMAIL = "reports@phish.directory"
    SUPPORT_EMAIL = "support@phish.directory"
    SENDER_EMAIL = "reports@transactional.phish.directory"

    # Replies to case_<id>@ this domain reach Report::CasesMailbox. The MX
    # record for it points at Postmark, see docs/inbound_email_setup.md.
    CASES_DOMAIN = "cases.phish.directory"

    def self.team_email
      Rails.application.credentials.dig(:reporting, :cc_email) || "team@phish.directory"
    end

    def self.version
      ENV.fetch("RELEASE_VERSION", "1.0.0")
    end
  end
end
