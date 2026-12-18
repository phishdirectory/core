# frozen_string_literal: true

module Api
  module V1
    module Phone
      # GET/POST /api/v1/phone/check and /bulk
      class PhoneNumbersController < BaseController
        include ObservableChecks

        checks Phish::PhoneNumber, param: :phone, bulk_param: :phones, bulk_label: "phone numbers",
               invalid_message: "Invalid phone number format. Expected E.164 format (e.g., +14155551234)"
      end
    end
  end
end
