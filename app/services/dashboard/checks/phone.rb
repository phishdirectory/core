# frozen_string_literal: true

module Dashboard
  module Checks
    class Phone < Base
      def model = Phish::PhoneNumber

      def heading = "Check Phone Number"
      def subheading = "Analyze phone numbers for scam and fraud activity"
      def placeholder = "+1 415 555 1234"
      def empty_hint = "We check the number against reputation data for scam and fraud reports."
      def submit_path_helper = :dashboard_check_phone_path
      def api_path = "/api/v1/phone/check"
      def field_label = "Phone number"
      def param = :phone

      def invalid_message = "Enter a phone number in international format, for example +14155551234."

      def normalization_note(original, normalized)
        return nil if original.to_s.strip == normalized

        "Checked #{normalized}, the international form of what you entered."
      end

      def details(record)
        [
          { label: "Type", value: record.phone_type.presence&.titleize || "Unknown" },
          { label: "Country", value: record.country_code.presence || "Unknown" },
          { label: "Carrier", value: record.carrier&.name.presence || "Unknown" }
        ]
      end
    end
  end
end
