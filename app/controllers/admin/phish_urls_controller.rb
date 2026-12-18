# frozen_string_literal: true

module Admin
  class PhishUrlsController < PhishRecordsController
    manages Phish::Url, title: "Phishing URLs", singular: "URL", plural: "URLs", heading: "URL Details",
            columns: %w[URL Classification Confidence Last\ Checked Added], xarf: true
  end
end
