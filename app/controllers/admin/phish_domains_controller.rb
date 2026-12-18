# frozen_string_literal: true

module Admin
  class PhishDomainsController < PhishRecordsController
    manages Phish::Domain, title: "Phishing domains", singular: "domain", plural: "domains",
            columns: %w[Domain Classification Confidence Last\ Checked Added], xarf: true
  end
end
