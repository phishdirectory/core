# frozen_string_literal: true

require "test_helper"

# These go to the team when a report needs a person, so each one has to
# render and reach the one team address.
class Report::TeamNotificationMailerTest < ActionMailer::TestCase
  setup do
    @case = create_test_report_case
  end

  test "a broken web form names the form and the error" do
    contact = create_test_abuse_contact(method: :web_form, email: nil, web_form_url: "https://host.example/abuse")
    submission = create_test_submission(@case, contact)

    mail = Report::TeamNotificationMailer.with(submission: submission, error: "form moved").delivery_failure

    assert_equal [ Report::Identity.team_email ], mail.to
    assert_includes mail.text_part.body.decoded, "https://host.example/abuse"
    assert_includes mail.text_part.body.decoded, "form moved"
  end

  test "an escalated case says why" do
    mail = Report::TeamNotificationMailer.with(case: @case, reason: "Manual escalation by pd_1").case_escalated

    assert_includes mail.subject, @case.case_number
    assert_includes mail.text_part.body.decoded, "Manual escalation by pd_1"
  end

  test "a case for manual review names the domain" do
    mail = Report::TeamNotificationMailer.with(case: @case, reason: "No abuse contacts found").manual_review_required

    assert_includes mail.html_part.body.decoded, @case.domain_name
  end

  test "a dispute shows the sender's email and the follow-up label" do
    email = @case.emails.create!(direction: "inbound", from_address: "owner@site.example",
                                 subject: "Wrong flag", body_text: "This is my bakery.")
    dispute, = Report::CaseDispute.open_or_continue!(@case, email)

    mail = Report::TeamNotificationMailer.with(dispute: dispute, email: email, follow_up: false).case_disputed
    follow_up = Report::TeamNotificationMailer.with(dispute: dispute, email: email, follow_up: true).case_disputed

    assert_equal [ Report::Identity.team_email ], mail.to
    assert_includes mail.subject, "[Dispute]"
    assert_includes follow_up.subject, "[Dispute follow-up]"
    assert_includes mail.text_part.body.decoded, "This is my bakery."
    assert_includes mail.html_part.body.decoded, "owner@site.example"
  end
end
