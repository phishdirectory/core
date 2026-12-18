# frozen_string_literal: true

module Api
  module V1
    module Email
      # GET/POST /api/v1/email/check and /bulk
      class EmailsController < BaseController
        include ObservableChecks

        checks Phish::Email, param: :email, bulk_param: :emails, bulk_label: "emails",
               invalid_message: "Invalid email format"
      end
    end
  end
end
