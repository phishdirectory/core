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

  SPF_PASS = "Pass (sender SPF authorized) identity=mailfrom; client-ip=192.0.2.1; envelope-from=owner@site.example"

  def dispute_email(from: "owner@site.example", **headers)
    receive_inbound_email_from_mail(
      to: @case.email_address, from: from, subject: "This is my site", body: "My site is not phishing.", **headers
    )
  end

  test "a verified sender who is not an abuse desk opens a dispute and gets an answer" do
    assert_enqueued_emails 2 do
      dispute_email("Received-SPF" => SPF_PASS)
    end

    dispute = @case.disputes.sole
    assert dispute.under_review?
    assert dispute.sender_verified?
    assert_equal "owner@site.example", dispute.from_address
    assert_equal [ dispute ], @case.emails.where(direction: "inbound").map(&:dispute)
    assert @case.disputed?
  end

  test "a forged sender opens a dispute but gets no mail" do
    dispute_email
    dispute_email(from: "victim@other.example",
                  "Received-SPF" => "Pass (sender SPF authorized) envelope-from=attacker@spammer.example")

    mailers = enqueued_jobs.map { |job| job["arguments"].first }.grep(String)
    assert_equal [ "Report::TeamNotificationMailer" ] * 2, mailers

    assert_not @case.disputes.find_by(from_address: "owner@site.example").sender_verified?
    assert_not @case.disputes.find_by(from_address: "victim@other.example").sender_verified?
  end

  test "a second email from the same sender joins the open dispute and tells only the team" do
    dispute_email("Received-SPF" => SPF_PASS)

    assert_enqueued_emails 1 do
      dispute_email(from: "Owner@Site.example", "Received-SPF" => SPF_PASS)
    end

    assert_equal 1, @case.disputes.count
    assert_equal 2, @case.disputes.sole.emails.count
  end

  test "a reply to a closed dispute joins it and does not open a new one" do
    dispute_email("Received-SPF" => SPF_PASS)
    dispute = @case.disputes.sole
    dispute.dismiss_by!(create_test_user(access_level: :admin))

    assert_enqueued_emails 1 do
      dispute_email("Received-SPF" => SPF_PASS)
    end

    assert_equal [ dispute ], @case.disputes.to_a
    assert dispute.reload.dismissed?
    assert_equal 2, dispute.emails.count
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

  test "a desk we reported to by web form is not a dispute when it answers by mail" do
    form = create_test_abuse_contact(method: :web_form, email: nil, web_form_url: "https://www.registrar.example/abuse")
    create_test_submission(@case, form)

    reply("Ticket 4411 opened.", from: "tickets@support.registrar.example")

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

  test "a flood of dispute mail stops emailing the team" do
    limit = Report::CasesMailbox::TEAM_ALERT_LIMIT
    limit.times { |i| dispute_email(from: "sender#{i}@site.example") }

    assert_no_enqueued_emails do
      dispute_email(from: "one-more@site.example")
    end
  end

  test "Cloudflare naming the host of an overturned case adds no report" do
    dispute_email("Received-SPF" => SPF_PASS)
    @case.disputes.sole.overturn_by!(create_test_user(access_level: :admin))

    assert_no_difference -> { @case.submissions.count } do
      reply(
        "IP Address: 192.0.2.10\nHosting Provider: Real Host Inc\nAbuse Email: abuse@realhost.example\n",
        from: "abuse@cloudflare.com"
      )
    end
  end

  test "a forged Received-SPF header below the real one does not verify the sender" do
    mail = Mail.new(to: @case.email_address, from: "victim@other.example", subject: "x", body: "y")
    mail.header["Received-SPF"] = "None (no SPF record) envelope-from=victim@other.example"
    mail.header["Received-SPF"] = "Pass (sender SPF authorized) envelope-from=victim@other.example"
    receive_inbound_email_from_source(mail.to_s)

    assert_not @case.disputes.sole.sender_verified?
  end

  test "a contact on a shared mail domain does not hide owners on it" do
    create_test_submission(@case, create_test_abuse_contact(email: "smallhost.abuse@gmail.com"))

    dispute_email(from: "owner@gmail.com")

    assert_equal [ "owner@gmail.com" ], @case.disputes.pluck(:from_address)
  end

  test "a contact on the reported site's own domain does not hide its owner" do
    create_test_submission(@case, create_test_abuse_contact(email: "abuse@#{@case.domain_name}"))

    dispute_email(from: "owner@#{@case.domain_name}")

    assert_equal 1, @case.disputes.count
  end

  test "a reply to an upheld dispute opens a new dispute" do
    dispute_email("Received-SPF" => SPF_PASS)
    @case.disputes.sole.uphold_by!(create_test_user(access_level: :admin), note: "Still phishing.")

    dispute_email("Received-SPF" => SPF_PASS)

    assert_equal %w[under_review upheld], @case.disputes.pluck(:status).sort
  end

  test "a new dispute from a verified sender reaches the team after a flood" do
    Report::CasesMailbox::TEAM_ALERT_LIMIT.next.times { |i| dispute_email(from: "forged#{i}@site.example") }

    assert_enqueued_emails 2 do
      dispute_email(from: "owner@site.example", "Received-SPF" => SPF_PASS)
    end
  end
end
