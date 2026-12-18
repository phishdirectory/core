# frozen_string_literal: true

module Admin
  class PhishDomainsController < PhishRecordsController
    manages Phish::Domain, title: "Phishing Domains", singular: "domain", plural: "domains",
            columns: %w[Domain Classification Confidence Last\ Checked Added]

    private

    def generate_xarf_report(domain)
      generator = Xarf::ReportGenerator.new
      report = generator.generate_for_domain(domain)
      return nil if report[:error]

      JSON.pretty_generate(report)
    end
  end
end
