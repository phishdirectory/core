# frozen_string_literal: true

require "test_helper"

class Report::CaseTest < ActiveSupport::TestCase
  test "a new case gets a random public token" do
    first = create_test_report_case
    second = create_test_report_case

    assert_match Report::Case::PUBLIC_TOKEN_FORMAT, first.public_token
    assert_not_equal first.public_token, second.public_token
  end

  test "the public url is on the app host" do
    report_case = create_test_report_case

    assert_equal "#{Rails.application.config.x.app_host}/case/#{report_case.public_token}", report_case.public_url
  end

  test "rotating the token keeps the case number" do
    report_case = create_test_report_case
    token = report_case.public_token
    number = report_case.case_number

    report_case.rotate_public_token!

    assert_not_equal token, report_case.public_token
    assert_equal number, report_case.case_number
    assert_nil Report::Case.find_by_public_token(token)
    assert_equal report_case, Report::Case.find_by_public_token(report_case.public_token)
  end

  test "a malformed token finds nothing" do
    create_test_report_case

    assert_nil Report::Case.find_by_public_token(nil)
    assert_nil Report::Case.find_by_public_token("")
    assert_nil Report::Case.find_by_public_token("' OR 1=1 --")
  end

  test "the report payload carries the public url and the scam type" do
    report_case = create_test_report_case
    report_case.verdict_snapshot.update!(scam_category: "financial_crypto", scam_subcategory: "fake_exchange")

    payload = report_case.report_payload

    assert_equal report_case.public_url, payload[:case_url]
    assert_equal "financial_crypto", payload[:scam_category]
    assert_equal "fake_exchange", payload[:scam_subcategory]
  end

  test "the scam type falls back to the reported record" do
    report_case = create_test_report_case
    report_case.reportable.update_columns(scam_category: "credential_theft", scam_subcategory: "fake_login_page")

    assert_equal "credential_theft", report_case.scam_category
    assert_equal "fake_login_page", report_case.scam_subcategory
  end
end
