# frozen_string_literal: true

require "test_helper"

class Report::CasesMailboxTest < ActionMailbox::TestCase
  include ActiveJob::TestHelper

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
end
