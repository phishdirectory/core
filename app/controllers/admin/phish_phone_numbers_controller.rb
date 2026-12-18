# frozen_string_literal: true

module Admin
  class PhishPhoneNumbersController < PhishRecordsController
    manages Phish::PhoneNumber, title: "Phone Numbers", singular: "phone number", plural: "phone numbers",
            columns: %w[Phone\ Number Classification Confidence Type Carrier Last\ Checked],
            includes: [ :carrier ]
  end
end
