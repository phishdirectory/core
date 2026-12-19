# frozen_string_literal: true

require "test_helper"

class CaseReportTest < ActiveSupport::TestCase
  test "each source is listed by name, verdict, confidence and evidence link" do
    report_case = create_test_report_case(sources: [
      { "service" => "urlscan", "verdict" => "phishing", "confidence" => 0.9, "reference" => "scan-1",
        "url" => "https://urlscan.io/result/scan-1/", "link_kind" => "exact" }
    ])

    html = ApplicationController.render(
      template: "reports/case_report", layout: "pdf",
      assigns: { report_case: report_case, domain: report_case.domain_name, url: nil,
                 verdict: report_case.verdict_snapshot, domain_info: {}, generated_at: Time.current }
    )

    assert_includes html, "urlscan.io: Phishing, 90%"
    assert_includes html, "90%"
    assert_includes html, "https://urlscan.io/result/scan-1/"
    assert_not_includes html, "link_kind"
    assert_not_includes html, "=&gt;"
  end
end
