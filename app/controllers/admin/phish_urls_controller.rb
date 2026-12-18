# frozen_string_literal: true

module Admin
  class PhishUrlsController < PhishRecordsController
    manages Phish::Url, title: "Phishing URLs", singular: "URL", plural: "URLs", heading: "URL Details",
            columns: %w[URL Classification Confidence Last\ Checked Added]

    private

    def generate_xarf_report(url)
      generator = Xarf::ReportGenerator.new
      report = generator.generate_for_url(url)
      return nil if report[:error]

      JSON.pretty_generate(report)
    end
  end
end
