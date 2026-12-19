# frozen_string_literal: true

require "test_helper"

# Every channel goes through the same job, so a sent, skipped or failed
# report means the same thing whichever way it was sent.
class Report::SubmitReportJobTest < ActiveJob::TestCase
  include ActionMailer::TestHelper

  ENDPOINT = "https://abuse-api.example.test/reports"

  setup do
    @case = create_test_report_case
    @case.start_submitting!
  end

  def api_contact(attrs = {})
    create_test_abuse_contact(
      { name: "Example Abuse API", method: :api, email: nil, api_endpoint: ENDPOINT, api_key: "secret" }.merge(attrs)
    )
  end

  test "an email report is sent once and the case waits for replies" do
    submission = create_test_submission(@case, create_test_abuse_contact)

    Report::SubmitReportJob.perform_now(submission.id)

    submission.reload
    assert submission.sent?
    assert_equal 1, submission.attempts
    assert_equal 1, submission.abuse_contact.reload.reports_sent
    assert @case.reload.awaiting_response?
    assert_equal 1, @case.emails.count
  end

  test "a failed attempt is kept and retried on the submission's schedule" do
    stub_request(:post, ENDPOINT).to_return(status: 500, body: "boom")
    submission = create_test_submission(@case, api_contact)

    assert_enqueued_with(job: Report::SubmitReportJob, args: [ submission.id ]) do
      Report::SubmitReportJob.perform_now(submission.id)
    end

    submission.reload
    assert submission.queued?
    assert_equal 1, submission.attempts
    assert_equal 500, submission.response_status_code
    assert_match "500", submission.last_error
    assert submission.next_retry_at.future?
  end

  test "the last allowed attempt fails the submission for good" do
    stub_request(:post, ENDPOINT).to_return(status: 500)
    submission = create_test_submission(@case, api_contact)
    submission.update!(attempts: submission.max_attempts - 1)

    assert_no_enqueued_jobs(only: Report::SubmitReportJob) do
      Report::SubmitReportJob.perform_now(submission.id)
    end

    assert submission.reload.failed?
  end

  test "a rate limited vendor is retried when it asked to be" do
    stub_request(:post, ENDPOINT).to_return(status: 429, headers: { "Retry-After" => "600" })
    submission = create_test_submission(@case, api_contact)

    Report::SubmitReportJob.perform_now(submission.id)

    assert_in_delta 600, submission.reload.next_retry_at - Time.current, 5
  end

  test "a web form without an automated handler is skipped" do
    contact = create_test_abuse_contact(name: "Handmade Host", method: :web_form, email: nil,
                                        web_form_url: "https://handmade.example/abuse")
    submission = create_test_submission(@case, contact)

    Report::SubmitReportJob.perform_now(submission.id)

    assert submission.reload.skipped?
  end

  test "a web form that fails for good alerts the team" do
    contact = create_test_abuse_contact(name: "GoDaddy", method: :web_form, email: nil,
                                        web_form_url: "https://godaddy.example/abuse")
    submission = create_test_submission(@case, contact)
    submission.update!(attempts: submission.max_attempts - 1)

    broken = ->(*) { raise Ferrum::Error, "form moved" }
    Ferrum::Browser.stub(:new, broken) do
      assert_enqueued_emails(1) { Report::SubmitReportJob.perform_now(submission.id) }
    end

    assert submission.reload.failed?
  end

  test "a hosting report waits for the registrar report, then goes out" do
    registrar = create_test_submission(@case, create_test_abuse_contact(contact_type: :registrar))
    hosting = @case.add_submission!(create_test_abuse_contact, depends_on: registrar)

    Report::SubmitReportJob.perform_now(hosting.id)
    assert hosting.reload.pending?

    assert_enqueued_with(job: Report::SubmitReportJob, args: [ hosting.id ]) do
      Report::SubmitReportJob.perform_now(registrar.id)
    end
  end

  test "a registrar report that failed for good no longer holds the hosting report back" do
    stub_request(:post, ENDPOINT).to_return(status: 500)
    registrar = create_test_submission(@case, api_contact(contact_type: :registrar))
    registrar.update!(attempts: registrar.max_attempts - 1)
    hosting = @case.add_submission!(create_test_abuse_contact, depends_on: registrar)

    assert_enqueued_with(job: Report::SubmitReportJob, args: [ hosting.id ]) do
      Report::SubmitReportJob.perform_now(registrar.id)
    end

    Report::SubmitReportJob.perform_now(hosting.id)
    assert hosting.reload.sent?
  end

  test "a submission that is no longer waiting is left alone" do
    submission = create_test_submission(@case, create_test_abuse_contact)
    submission.skip!

    Report::SubmitReportJob.perform_now(submission.id)

    assert_equal 0, submission.reload.attempts
  end

  test "a disputed case holds the report until the hold ends" do
    submission = create_test_submission(@case, create_test_abuse_contact)
    email = @case.emails.create!(direction: "inbound", from_address: "owner@site.example")
    Report::CaseDispute.open_or_continue!(@case, email)

    assert_enqueued_with(job: Report::SubmitReportJob, args: [ submission.id ], at: @case.reports_held_until) do
      Report::SubmitReportJob.perform_now(submission.id)
    end

    assert submission.reload.pending?
    assert_equal 0, submission.attempts
  end
end
