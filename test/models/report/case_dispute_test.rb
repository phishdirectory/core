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
    @unsent = create_test_submission(@case, create_test_abuse_contact(email: "abuse@registrar.example"))
    @dispute = open_dispute("owner@site.example")
    @admin = create_test_user(access_level: :admin)
  end

  def open_dispute(from, verified: true, report_case: @case)
    email = report_case.emails.create!(direction: "inbound", from_address: from, subject: "Not phishing")
    Report::CaseDispute.open_or_continue!(report_case, email, verified: verified).first
  end

  test "upholding keeps the classification and tells a verified sender why" do
    assert_enqueued_email_with Report::DisputeMailer, :upheld, params: { dispute: @dispute } do
      @dispute.uphold_by!(@admin, note: "The page asks for bank passwords.")
    end

    assert @dispute.reload.upheld?
    assert_equal @admin, @dispute.resolved_by
    assert_equal "The page asks for bank passwords.", @dispute.resolution_note
    assert_not @case.disputed?
    assert @unsent.reload.pending?
  end

  test "an unverified sender gets no mail" do
    dispute = open_dispute("someone@forged.example", verified: false)

    assert_no_enqueued_emails do
      dispute.uphold_by!(@admin, note: "Still phishing.")
    end
  end

  test "overturning protects the site, skips unsent reports and resolves the case" do
    other = open_dispute("partner@site.example")

    assert_enqueued_emails 2 do
      @dispute.overturn_by!(@admin)
    end

    assert @dispute.reload.overturned?
    assert other.reload.overturned?
    assert @unsent.reload.skipped?
    assert @sent.reload.sent?
    assert @case.reload.resolved?
    assert @case.site_protected?
    assert_equal @admin, @case.reportable.protection.protected_by
    assert_not @case.public_page_visible?
  end

  test "a case that sent nothing yet can be withdrawn" do
    report_case = create_test_report_case
    create_test_submission(report_case, @contact)

    open_dispute("owner@other.example", report_case: report_case).overturn_by!(@admin)

    assert report_case.reload.resolved?
  end

  test "dismissing changes nothing and emails nobody" do
    assert_no_enqueued_emails do
      @dispute.dismiss_by!(@admin)
    end

    assert @dispute.reload.dismissed?
    assert_not @case.reload.site_protected?
  end

  test "a dispute closed elsewhere cannot be closed again" do
    stale = Report::CaseDispute.find(@dispute.id)
    @dispute.dismiss_by!(@admin)

    assert_raises(AASM::InvalidTransition) { stale.overturn_by!(@admin) }
    assert stale.reload.dismissed?
    assert_not @case.reload.site_protected?
  end

  test "the first email is the first one received, whatever its Date header says" do
    later = @case.emails.create!(direction: "inbound", from_address: "owner@site.example", received_at: 1.year.ago)
    Report::CaseDispute.open_or_continue!(@case, later)

    assert_not_equal later, @dispute.reload.first_email
  end

  test "an overturn gives the note only to its own sender" do
    other = open_dispute("partner@site.example")

    @dispute.overturn_by!(@admin, note: "Thanks Alice, the invoice proves it.")

    assert_equal "Thanks Alice, the invoice proves it.", @dispute.reload.resolution_note
    assert_nil other.reload.resolution_note
  end

  test "a protected domain stops the reports of a URL case on it" do
    url = Phish::Url.create!(url: "https://#{@case.domain_name}/login")
    url_case = Report::Case.create!(reportable: url, verdict_snapshot: @case.verdict_snapshot, confidence_at_creation: 0.9)
    submission = create_test_submission(url_case, @contact)

    @dispute.overturn_by!(@admin)
    Report::SubmitReportJob.perform_now(submission.id)

    assert submission.reload.skipped?
    assert url_case.reload.resolved?
  end
end
