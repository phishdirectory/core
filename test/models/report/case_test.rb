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

  # A case written by code that predates the token, as during a rolling
  # deploy, is loaded without one.
  def legacy_case
    report_case = create_test_report_case
    report_case.public_token = nil
    report_case.clear_changes_information
    report_case
  end

  test "a case without a token can still be updated" do
    report_case = legacy_case

    report_case.update!(notes: "still works")

    assert_match Report::Case::PUBLIC_TOKEN_FORMAT, report_case.reload.public_token
  end

  test "a case without a token still has a public url and a report payload" do
    report_case = legacy_case

    assert_match %r{/case/\h{32}\z}, report_case.public_url
    assert_equal report_case.public_url, report_case.report_payload[:case_url]
    assert_equal report_case.public_token, Report::Case.find(report_case.id).public_token
  end

  test "the database gives a token to a row inserted without one" do
    report_case = create_test_report_case
    token = Report::Case.connection.select_value(<<~SQL.squish)
      INSERT INTO report_cases (case_number, confidence_at_creation, created_at, updated_at, reportable_id, reportable_type, verdict_snapshot_id)
      VALUES ('case_legacy', 0.9, now(), now(), '#{report_case.reportable_id}', 'Phish::Domain', '#{report_case.verdict_snapshot_id}')
      RETURNING public_token
    SQL

    assert_match Report::Case::PUBLIC_TOKEN_FORMAT, token
  end

  test "versions never store the token" do
    report_case = create_test_report_case
    report_case.rotate_public_token!
    report_case.update!(notes: "changed")

    stored = report_case.versions.flat_map { |version| [ version.object, version.object_changes ] }.compact.join

    assert report_case.versions.any?
    assert_not_includes stored, "public_token"
  end
end
