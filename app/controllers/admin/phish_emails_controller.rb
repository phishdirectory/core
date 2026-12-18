# frozen_string_literal: true

module Admin
  class PhishEmailsController < PhishRecordsController
    manages Phish::Email, title: "Emails", singular: "email", plural: "emails",
            columns: %w[Email Classification Confidence Attributes Last\ Checked]
  end
end
