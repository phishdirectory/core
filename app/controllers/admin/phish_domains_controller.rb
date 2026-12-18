# frozen_string_literal: true

module Admin
  class PhishDomainsController < PhishRecordsController
    manages Phish::Domain, title: "Phishing Domains", singular: "domain", plural: "domains",
            columns: %w[Domain Classification Confidence Last\ Checked Added]

    private

    def generate_xarf_report(record) = Xarf::ReportGenerator.json_for(record)
  end
end
