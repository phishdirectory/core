# frozen_string_literal: true

require "test_helper"

class Report::CheckCleandnsStatusJobTest < ActiveJob::TestCase
  setup do
    report_case = create_test_report_case
    report_case.start_submitting!
    contact = create_test_abuse_contact(name: "CleanDNS", method: :api, email: nil, api_key: "secret",
                                        api_endpoint: "https://api.cleandns.dev/v2/abuse/report")
    @submission = create_test_submission(report_case, contact)
    @submission.enqueue!
    @submission.mark_sent!
    @submission.update!(submission_reference: "cdns-42")
  end

  def stub_status(*statuses)
    stub_request(:get, "https://api.cleandns.dev/v2/abuse/status/cdns-42")
      .to_return(status: 200, body: { status: statuses }.to_json, headers: { "Content-Type" => "application/json" })
  end

  test "a status in progress acknowledges the report and keeps polling" do
    stub_status("With Target")

    assert_enqueued_with(job: Report::CheckCleandnsStatusJob) do
      Report::CheckCleandnsStatusJob.perform_now(@submission.id)
    end

    assert @submission.reload.acknowledged?
  end

  test "a takedown resolves the report and stops polling" do
    stub_status("Suspended")

    assert_no_enqueued_jobs(only: Report::CheckCleandnsStatusJob) do
      Report::CheckCleandnsStatusJob.perform_now(@submission.id)
    end

    assert @submission.reload.resolved?
    assert @submission.acknowledged_at.present?
  end

  test "an outage at CleanDNS only waits for the next check" do
    stub_request(:get, "https://api.cleandns.dev/v2/abuse/status/cdns-42").to_return(status: 503)

    assert_enqueued_with(job: Report::CheckCleandnsStatusJob) do
      Report::CheckCleandnsStatusJob.perform_now(@submission.id)
    end

    assert @submission.reload.sent?
  end

  test "a timeout or a refused connection only waits for the next check" do
    [ :timeout, Errno::ECONNREFUSED, Faraday::SSLError ].each do |failure|
      request = stub_request(:get, "https://api.cleandns.dev/v2/abuse/status/cdns-42")
      failure == :timeout ? request.to_timeout : request.to_raise(failure)

      assert_enqueued_with(job: Report::CheckCleandnsStatusJob) do
        Report::CheckCleandnsStatusJob.perform_now(@submission.id)
      end
      assert @submission.reload.sent?, failure.to_s
    end
  end
end
