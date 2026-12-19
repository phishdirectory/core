# frozen_string_literal: true

require "test_helper"

class AdminReportPagesTest < ActionDispatch::IntegrationTest
  setup do
    sign_in(create_test_user(access_level: :admin))
    @case = create_test_report_case
    @contact = create_test_abuse_contact(trusted_reporter: true)
    create_test_submission(@case, @contact)
  end

  def url_case(url)
    record = Phish::Url.create!(url: url)
    Report::Case.create!(reportable: record, verdict_snapshot: @case.verdict_snapshot, confidence_at_creation: 0.9)
  end

  test "the report pages render" do
    [ admin_report_cases_path, admin_report_case_path(@case),
      admin_report_abuse_contacts_path, admin_report_abuse_contact_path(@contact) ].each do |path|
      get path
      assert_response :success, "#{path} did not render"
    end
  end

  test "case search matches the domain, the URL and the case number" do
    url_case = url_case("https://login-#{SecureRandom.hex(3)}.example/verify")

    get admin_report_cases_path(q: @case.domain_name)
    assert_response :success
    assert_includes response.body, @case.case_number
    assert_not_includes response.body, url_case.case_number

    get admin_report_cases_path(q: "/verify")
    assert_includes response.body, url_case.case_number
    assert_not_includes response.body, @case.case_number

    get admin_report_cases_path(q: @case.case_number)
    assert_includes response.body, @case.case_number
  end

  test "case search treats LIKE wildcards literally" do
    get admin_report_cases_path(q: "%")

    assert_response :success
    assert_not_includes response.body, @case.case_number
  end

  test "case pages keep the manual review filter" do
    30.times { create_test_report_case.update!(requires_manual_review: true) }

    get admin_report_cases_path(manual_review: "true")

    assert_select "a[rel=next][href=?]", admin_report_cases_path(manual_review: "true", page: 2)
  end

  test "contact pages keep the active filter" do
    30.times { create_test_abuse_contact }

    get admin_report_abuse_contacts_path(active: "true")

    assert_select "a[rel=next][href=?]", admin_report_abuse_contacts_path(active: "true", page: 2)
  end

  test "the contact list shows the type and the trusted badge" do
    get admin_report_abuse_contacts_path

    assert_select "span", text: "Hosting"
    assert_select "span", text: "Trusted"
  end

  test "the case page shows the public link and an admin can rotate it" do
    get admin_report_case_path(@case)
    assert_includes response.body, @case.public_url

    old_url = @case.public_url
    post rotate_public_link_admin_report_case_path(@case)

    assert_redirected_to admin_report_case_path(@case)
    assert_not_equal old_url, @case.reload.public_url
    get old_url.delete_prefix(Rails.application.config.x.app_host)
    assert_response :not_found
  end
end
