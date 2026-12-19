# frozen_string_literal: true

require "test_helper"

class Report::CasesMailboxTest < ActionMailbox::TestCase
  include ActiveJob::TestHelper
  include ActionMailer::TestHelper

  setup do
    @case = create_test_report_case
    @case.start_submitting!
    @contact = create_test_abuse_contact(email: "abuse@host.example")
    @submission = create_test_submission(@case, @contact)
    @submission.enqueue!
    @submission.mark_sent!
  end

  def reply(body, from: "abuse@host.example", subject: "Re: report")
    receive_inbound_email_from_mail(to: @case.email_address, from: from, subject: subject, body: body)
  end

  test "a reply is kept on the case" do
    reply("Hello")

    assert_equal 1, @case.emails.where(direction: "inbound").count
  end

  test "an acknowledgment moves the report forward" do
    reply("Thank you for your report, we are investigating.")

    assert @submission.reload.acknowledged?
  end

  test "a takedown resolves the report" do
    reply("The domain has been suspended.")

    assert @submission.reload.resolved?
  end

  test "mail for an unknown case bounces" do
    inbound = receive_inbound_email_from_mail(to: "case_zzzzzzzz@cases.phish.directory", from: "x@y.example", body: "hi")

    assert inbound.bounced?
  end

  test "a host Cloudflare names gets its own report, sent at once" do
    assert_enqueued_with(job: Report::SubmitReportJob) do
      reply(
        "The actual host of this site appears to be:\nIP Address: 192.0.2.10\n" \
        "Hosting Provider: Real Host Inc\nAbuse Email: abuse@realhost.example\n",
        from: "abuse@cloudflare.com"
      )
    end

    contact = Report::AbuseContact.find_by(email: "abuse@realhost.example")
    submission = @case.submissions.find_by(abuse_contact: contact)

    assert_equal "Real Host Inc", contact.name
    assert_equal "192.0.2.10", submission.payload["discovered_ip"]
  end

  test "a reply from a look-alike of Cloudflare does not add a hosting contact" do
    assert_no_difference -> { Report::AbuseContact.count } do
      reply(
        "IP Address: 192.0.2.10\nHosting Provider: Evil Host\nAbuse Email: abuse@evil.example\n",
        from: "abuse@evilcloudflare.com"
      )
    end
  end

  def dispute_email(from: "owner@site.example", **headers)
    receive_inbound_email_from_mail(
      to: @case.email_address, from: from, subject: "This is my site", body: "My site is not phishing.", **headers
    )
  end

  test "an email from someone who is not an abuse contact opens a dispute" do
    assert_enqueued_emails 2 do
      dispute_email
    end

    dispute = @case.disputes.sole
    assert dispute.under_review?
    assert_equal "owner@site.example", dispute.from_address
    assert_equal [ dispute ], @case.emails.where(direction: "inbound").map(&:dispute)
    assert @case.disputed?
  end

  test "a second email from the same sender joins the open dispute and tells only the team" do
    dispute_email

    assert_enqueued_emails 1 do
      dispute_email(from: "Owner@Site.example")
    end

    assert_equal 1, @case.disputes.count
    assert_equal 2, @case.disputes.sole.emails.count
  end

  test "a reply from an abuse contact is not a dispute" do
    reply("Thank you for your report, we are investigating.")

    assert_empty @case.disputes
  end

  test "an abuse desk we know from another case is not a dispute" do
    create_test_abuse_contact(email: "abuse@other-registrar.example")

    reply("We are looking into it.", from: "abuse@other-registrar.example")

    assert_empty @case.disputes
  end

  test "our own copy of a report is not a dispute" do
    reply("[Automated] report", from: "reports@transactional.phish.directory")

    assert_empty @case.disputes
  end

  test "automatic mail is kept but never opens a dispute or gets an answer" do
    assert_no_enqueued_emails do
      dispute_email("Auto-Submitted" => "auto-replied")
      dispute_email(from: "owner2@site.example", "Precedence" => "bulk")
      dispute_email(from: "noreply@site.example")
    end

    assert_empty @case.disputes
    assert_equal 3, @case.emails.where(direction: "inbound").count
  end
end
