# frozen_string_literal: true

module Dashboard
  module Checks
    class Domain < Base
      def model = Phish::Domain

      def heading = "Check Domain"
      def subheading = "Analyze domains for phishing threats"
      def placeholder = "example.com"
      def empty_hint = "We check it against Google Safe Browsing, VirusTotal, URLScan and other threat intelligence sources."
      def submit_path_helper = :dashboard_check_path
      def api_path = "/api/v1/domain/check"

      # Pasting a full link is the common case, and we quietly threw away
      # everything after the host without saying so.
      def normalization_note(original, normalized)
        return nil if original.strip.casecmp?(normalized)

        "Checked the domain #{normalized} from what you entered. " \
          "To check a full link instead, use the URL check."
      end
    end
  end
end
