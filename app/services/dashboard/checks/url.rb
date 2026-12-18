# frozen_string_literal: true

module Dashboard
  module Checks
    # The homepage has always advertised URL verification and Phish::Url has
    # always existed, but there was no way to check one from the dashboard.
    class Url < Base
      def model = Phish::Url

      def heading = "Check URL"
      def subheading = "Analyze full links, including the path"
      def placeholder = "https://example.com/login"
      def empty_hint = "Paste the whole link. The path and query are part of what gets checked."
      def submit_path_helper = :dashboard_check_url_path
      def api_path = "/api/v1/url/check"

      def invalid_message = "That does not look like a valid URL."

      def normalization_note(original, normalized)
        return nil if original.strip == normalized

        "Checked #{normalized}."
      end

      def details(record)
        [ { label: "Host", value: record.domain.presence || "Unknown" } ]
      end
    end
  end
end
