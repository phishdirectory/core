# frozen_string_literal: true

require "test_helper"

class Report::CaseDisputeTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper
  include ActionMailer::TestHelper

  setup do
    @case = create_test_report_case
    @case.start_submitting!
    @contact = create_test_abuse_contact(email: "abuse@host.example")
    @sent = create_test_submission(@case, @contact)
    @sent.enqueue!
    @sent.mark_sent!
    @held = create_test_submission(@case, create_test_abuse_contact(email: "abuse@registrar.example"))
    @email = @case.emails.create!(direction: "inbound", from_address: "owner@site.example",
                                  subject: "Not phishing", body_text: "This is my shop.")
    @dispute, @opened = Report::CaseDispute.open_or_continue!(@case, @email)
    @admin = create_test_user(access_level: :admin)
  end

  test "an open dispute holds new reports for a limited time" do
    assert @opened
    assert_in_delta @dispute.created_at + Report::Case::DISPUTE_HOLD, @case.reports_held_until, 1.second
  end

  test "an unanswered dispute stops holding reports after the hold" do
    @dispute.update_columns(created_at: (Report::Case::DISPUTE_HOLD + 1.minute).ago)

    assert_nil @case.reports_held_until
    assert @case.disputed?
  end

  test "upholding sends the held reports and the reason" do
    assert_enqueued_with(job: Report::SubmitReportJob, args: [ @held.id ]) do
      assert_enqueued_email_with Report::DisputeMailer, :upheld, params: { dispute: @dispute } do
        @dispute.uphold_by!(@admin, note: "The page asks for bank passwords.")
      end
    end

    assert @dispute.reload.upheld?
    assert_equal @admin, @dispute.resolved_by
    assert_equal "The page asks for bank passwords.", @dispute.resolution_note
    assert_not @case.disputed?
  end

  test "after an upheld dispute, a new dispute holds nothing" do
    @dispute.uphold_by!(@admin, note: "Still phishing.")
    again = @case.emails.create!(direction: "inbound", from_address: "owner@site.example", subject: "No")
    _dispute, opened = Report::CaseDispute.open_or_continue!(@case, again)

    assert opened
    assert @case.disputed?
    assert_nil @case.reports_held_until
  end

  test "overturning protects the site, drops unsent reports and resolves the case" do
    assert_enqueued_email_with Report::DisputeMailer, :overturned, params: { dispute: @dispute } do
      @dispute.overturn_by!(@admin)
    end

    assert @dispute.reload.overturned?
    assert @held.reload.skipped?
    assert @sent.reload.sent?
    assert @case.reload.resolved?
    assert @case.reportable.protected?
    assert_equal @admin, @case.reportable.protection.protected_by
    assert_not @case.public_page_visible?
  end

  test "a case that sent nothing yet can be withdrawn" do
    report_case = create_test_report_case
    create_test_submission(report_case, @contact)
    dispute, = Report::CaseDispute.open_or_continue!(
      report_case, report_case.emails.create!(direction: "inbound", from_address: "owner@other.example")
    )

    dispute.overturn_by!(@admin)

    assert report_case.reload.resolved?
  end

  test "dismissing sends the held reports and emails nobody" do
    assert_no_enqueued_emails do
      assert_enqueued_with(job: Report::SubmitReportJob, args: [ @held.id ]) do
        @dispute.dismiss_by!(@admin)
      end
    end

    assert @dispute.reload.dismissed?
  end

  test "a closed dispute cannot be closed again" do
    @dispute.dismiss_by!(@admin)

    assert_raises(AASM::InvalidTransition) { @dispute.overturn_by!(@admin) }
    assert_not @case.reportable.reload.protected?
  end
end
