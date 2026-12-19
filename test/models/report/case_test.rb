# frozen_string_literal: true

require "test_helper"

class Report::CaseTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper
  include ActionMailer::TestHelper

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

  test "the report payload carries the scam type but not the public url" do
    report_case = create_test_report_case
    report_case.verdict_snapshot.update!(scam_category: "financial_crypto", scam_subcategory: "fake_exchange")

    payload = report_case.report_payload

    assert_not payload.key?(:case_url), "a stored link would keep a live token in the submission and its versions"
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

  test "escalate_by! escalates the case and emails the team with the author" do
    report_case = create_test_report_case
    user = create_test_user(access_level: :admin)

    assert_enqueued_email_with Report::TeamNotificationMailer, :case_escalated,
                               params: { case: report_case, reason: "Manual escalation by #{user.pd_id}" } do
      assert report_case.escalate_by!(user)
    end
    assert report_case.reload.escalated?
  end

  test "escalate_by! does nothing to a case that cannot be escalated" do
    report_case = create_test_report_case
    report_case.update_columns(status: "resolved")
    user = create_test_user(access_level: :admin)

    assert_no_enqueued_emails do
      assert_not report_case.escalate_by!(user)
    end
    assert report_case.reload.resolved?
  end

  test "resolve_with_lock! resolves a case that may be resolved" do
    report_case = create_test_report_case
    report_case.update_columns(status: "escalated")

    assert report_case.resolve_with_lock!
    assert report_case.reload.resolved?
    assert report_case.resolved_at
  end

  test "resolve_with_lock! does nothing to a case that cannot be resolved" do
    report_case = create_test_report_case

    assert_not report_case.resolve_with_lock!
    assert report_case.reload.pending?
  end

  test "resolve_with_lock! on a stale copy of a resolved case does nothing" do
    report_case = create_test_report_case
    report_case.update_columns(status: "escalated")
    stale = Report::Case.find(report_case.id)

    assert report_case.resolve_with_lock!
    resolved_at = report_case.reload.resolved_at
    assert_not stale.resolve_with_lock!
    assert_equal resolved_at, report_case.reload.resolved_at
  end

  def failed_submission(report_case)
    submission = create_test_submission(report_case, create_test_abuse_contact)
    submission.update_columns(status: "failed", attempts: 3, last_error: "boom")
    submission
  end

  test "retry_submission_by! sets a failed submission back to pending and queues it" do
    report_case = create_test_report_case
    submission = failed_submission(report_case)

    assert_enqueued_with(job: Report::SubmitReportJob, args: [ submission.id ]) do
      assert report_case.retry_submission_by!(submission.public_id)
    end
    submission.reload
    assert submission.pending?
    assert_equal 0, submission.attempts
    assert_nil submission.last_error
  end

  test "retry_submission_by! does nothing to a submission that has not failed" do
    report_case = create_test_report_case
    submission = create_test_submission(report_case, create_test_abuse_contact)

    assert_no_enqueued_jobs(only: Report::SubmitReportJob) do
      assert_not report_case.retry_submission_by!(submission.public_id)
    end
    assert submission.reload.pending?
  end

  test "retry_submission_by! finds only the submissions of this case" do
    report_case = create_test_report_case
    other = failed_submission(create_test_report_case)

    assert_raises(ActiveRecord::RecordNotFound) { report_case.retry_submission_by!(other.public_id) }
    assert other.reload.failed?
  end

  test "escalate_by! on a stale copy of an escalated case does nothing and sends no second email" do
    report_case = create_test_report_case
    stale = Report::Case.find(report_case.id)
    user = create_test_user(access_level: :admin)

    assert report_case.escalate_by!(user)
    assert_no_enqueued_emails do
      assert_not stale.escalate_by!(user)
    end
  end

  test "escalate_by! with no user changes nothing" do
    report_case = create_test_report_case

    assert_raises(NoMethodError) { report_case.escalate_by!(nil) }
    assert report_case.reload.pending?
  end

  test "escalate_by! records the whodunnit that the caller set" do
    report_case = create_test_report_case
    user = create_test_user(access_level: :admin)

    PaperTrail.request(whodunnit: user.pd_id) { report_case.escalate_by!(user) }

    assert_equal user.pd_id, report_case.versions.last.whodunnit
  end

  test "retry_submission_by! on a stale copy of a retried submission queues no second job" do
    report_case = create_test_report_case
    submission = failed_submission(report_case)
    stale_case = Report::Case.find(report_case.id)

    assert report_case.retry_submission_by!(submission.public_id)
    assert_no_enqueued_jobs(only: Report::SubmitReportJob) do
      assert_not stale_case.retry_submission_by!(submission.public_id)
    end
  end

  test "retry_submission_by! records the whodunnit that the caller set" do
    report_case = create_test_report_case
    submission = failed_submission(report_case)

    PaperTrail.request(whodunnit: "pd_admin") { report_case.retry_submission_by!(submission.public_id) }

    assert_equal "pd_admin", submission.versions.last.whodunnit
  end
end
