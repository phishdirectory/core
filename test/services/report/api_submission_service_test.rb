# frozen_string_literal: true

require "test_helper"

class Report::ApiSubmissionServiceTest < ActiveSupport::TestCase
  include ActionMailer::TestHelper

  class CloudflareAccountSubmission < Report::ApiSubmissionService
    private def cloudflare_credentials = { account_id: "acct123" }
  end

  class CloudflareWithoutAccount < Report::ApiSubmissionService
    private def cloudflare_credentials = {}
  end

  setup do
    @case = create_test_report_case
  end

  def submission_for(attrs)
    contact = create_test_abuse_contact({ method: :api, email: nil, api_key: "secret" }.merge(attrs))
    create_test_submission(@case, contact)
  end

  test "the CleanDNS report id is kept so the status can be polled" do
    stub_request(:post, "https://api.cleandns.dev/v2/abuse/report")
      .to_return(status: 200, body: { reports: [ { id: "cdns-42" } ] }.to_json,
                 headers: { "Content-Type" => "application/json; charset=utf-8" })
    submission = submission_for(name: "CleanDNS", api_endpoint: "https://api.cleandns.dev/v2/abuse/report")

    assert_equal :sent, Report::ApiSubmissionService.new(submission).deliver
    assert_equal "cdns-42", submission.reload.submission_reference
    assert_equal 200, submission.response_status_code
  end

  test "a report CleanDNS rejects is a failure, not a send" do
    stub_request(:post, "https://api.cleandns.dev/v2/abuse/report")
      .to_return(status: 200, body: { failure: 1, reports: [ { error: "duplicate" } ] }.to_json,
                 headers: { "Content-Type" => "application/json" })
    submission = submission_for(name: "CleanDNS", api_endpoint: "https://api.cleandns.dev/v2/abuse/report")

    error = assert_raises(Report::BaseService::ServiceError) { Report::ApiSubmissionService.new(submission).deliver }
    assert_match "duplicate", error.message
  end

  test "a Cloudflare report goes to the account's abuse reports API as a phishing report" do
    request = stub_request(:post, %r{\Ahttps://api\.cloudflare\.com/client/v4/accounts/[^/]+/abuse-reports/abuse_phishing\z})
      .with(headers: { "Authorization" => "Bearer secret" }) { |req|
        body = JSON.parse(req.body)
        body["act"] == "abuse_phishing" && body["email"] == body["email2"] && body["owner_notification"] == "send-anon"
      }
      .to_return(status: 200, body: { abuse_rand: "cf-report-1", request: { act: "abuse_phishing" }, result: "success" }.to_json,
                 headers: { "Content-Type" => "application/json" })
    submission = submission_for(name: "Cloudflare")

    assert_equal :sent, CloudflareAccountSubmission.new(submission).deliver

    assert_requested request
    assert_equal "cf-report-1", submission.reload.submission_reference
  end

  test "a Cloudflare report the API turns down is a failure" do
    stub_request(:post, %r{api\.cloudflare\.com/client/v4/accounts/.+/abuse-reports/abuse_phishing})
      .to_return(status: 200, body: { success: false, errors: [ { code: 1, message: "invalid urls" } ] }.to_json,
                 headers: { "Content-Type" => "application/json" })

    error = assert_raises(Report::BaseService::ServiceError) { CloudflareAccountSubmission.new(submission_for(name: "Cloudflare")).deliver }
    assert_match "invalid urls", error.message
  end

  test "a Cloudflare refusal keeps Cloudflare's reason as the error" do
    stub_request(:post, %r{api\.cloudflare\.com/client/v4/accounts/.+/abuse-reports/abuse_phishing})
      .to_return(status: 403, body: { success: false, errors: [ { code: 10000, message: "Authentication error" } ] }.to_json,
                 headers: { "Content-Type" => "application/json" })
    submission = submission_for(name: "Cloudflare")

    error = assert_raises(Report::BaseService::ServiceError) { CloudflareAccountSubmission.new(submission).deliver }
    assert_match "403", error.message
    assert_match "Authentication error", error.message
    assert_no_match "errors", error.message
    assert_equal 403, submission.reload.response_status_code
  end

  test "Cloudflare without an account id fails, so the team hears about it" do
    assert_raises(Report::BaseService::ServiceError) { CloudflareWithoutAccount.new(submission_for(name: "Cloudflare")).deliver }
  end

  test "an API report that fails for good alerts the team" do
    submission = submission_for(name: "Cloudflare")

    assert_enqueued_emails(1) { Report::ApiSubmissionService.new(submission).permanently_failed(StandardError.new("403")) }
  end

  test "a contact can pin the generic handler over a vendor name" do
    request = stub_request(:post, "https://netcraft-proxy.example.test/report")
      .to_return(status: 200, body: { id: "g-1" }.to_json, headers: { "Content-Type" => "application/json" })
    submission = submission_for(name: "Netcraft mirror", api_endpoint: "https://netcraft-proxy.example.test/report",
                                web_form_fields: { "handler" => "generic" })

    Report::ApiSubmissionService.new(submission).deliver

    assert_requested request
  end

  test "a contact we hold no key for is skipped, not retried" do
    submission = submission_for(name: "Spamhaus", api_key: nil)

    assert_equal :skipped, Report::ApiSubmissionService.new(submission).deliver
  end

  test "a Netcraft report needs no key and keeps the uuid" do
    submission = submission_for(name: "Netcraft", api_key: nil)
    target = submission.report_payload.target_url
    request = stub_request(:post, "https://report.netcraft.com/api/v3/report/urls")
      .with { |req| JSON.parse(req.body)["urls"] == [ { "url" => target } ] }
      .to_return(status: 200, body: { message: "Successfully reported", uuid: "nc-1" }.to_json,
                 headers: { "Content-Type" => "application/json" })

    assert_equal :sent, Report::ApiSubmissionService.new(submission).deliver
    assert_requested request
    assert_equal "nc-1", submission.reload.submission_reference
  end

  test "a Spamhaus report uses the phishing threat code Spamhaus lists" do
    stub_request(:get, "https://submit.spamhaus.org/portal/api/v1/lookup/threats-types")
      .to_return(status: 200, body: [ { code: "source-of-spam", type: "*" }, { code: "phishing-site", type: "*" } ].to_json,
                 headers: { "Content-Type" => "application/json" })
    request = stub_request(:post, %r{\Ahttps://submit\.spamhaus\.org/portal/api/v1/submissions/add/(url|domain)\z})
      .with(headers: { "Authorization" => "Bearer secret" }) { |req| JSON.parse(req.body)["threat_type"] == "phishing-site" }
      .to_return(status: 200, body: { id: "sh-1" }.to_json, headers: { "Content-Type" => "application/json" })
    submission = submission_for(name: "Spamhaus")

    Report::ApiSubmissionService.new(submission).deliver

    assert_requested request
    assert_equal "sh-1", submission.reload.submission_reference
  end

  test "a CRDF report sends an idempotency key and keeps the reference" do
    submission = submission_for(name: "CRDF ThreatCenter")
    request = stub_request(:post, "https://threatcenter.crdf.fr/api/v2/submissions")
      .with(headers: { "Authorization" => "Bearer secret", "Idempotency-Key" => "pd-#{submission.id}" })
      .to_return(status: 202, body: { error: false, data: { ref: "crdf-1" } }.to_json,
                 headers: { "Content-Type" => "application/json" })

    Report::ApiSubmissionService.new(submission).deliver

    assert_requested request
    assert_equal "crdf-1", submission.reload.submission_reference
  end

  test "a ChainPatrol report blocks the target URL" do
    request = stub_request(:post, "https://app.chainpatrol.io/api/v2/report/create")
      .with(headers: { "X-API-KEY" => "secret" }) { |req| JSON.parse(req.body).dig("assets", 0, "status") == "BLOCKED" }
      .to_return(status: 200, body: { id: 1679208 }.to_json, headers: { "Content-Type" => "application/json" })
    submission = submission_for(name: "ChainPatrol")

    Report::ApiSubmissionService.new(submission).deliver

    assert_requested request
    assert_equal "1679208", submission.reload.submission_reference
  end

  test "urlscan and Google Safe Browsing reports go to the vendor API paths" do
    urlscan = stub_request(:post, "https://urlscan.io/api/v1/scan/")
      .to_return(status: 200, body: { uuid: "scan-1" }.to_json, headers: { "Content-Type" => "application/json" })
    safe_browsing = stub_request(:post, "https://safebrowsing.googleapis.com/v4/threatHits?key=secret")
      .to_return(status: 200, body: { submissionId: "gsb-1" }.to_json, headers: { "Content-Type" => "application/json" })

    Report::ApiSubmissionService.new(submission_for(name: "urlscan")).deliver
    Report::ApiSubmissionService.new(submission_for(name: "Google Safe Browsing")).deliver

    assert_requested urlscan
    assert_requested safe_browsing
  end

  test "the generic handler can send its key as a query parameter" do
    request = stub_request(:post, "https://abuse.example.test/report?token=secret")
      .to_return(status: 200, body: { ticket_id: 7 }.to_json, headers: { "Content-Type" => "application/json" })
    submission = submission_for(
      name: "Example Host",
      api_endpoint: "https://abuse.example.test/report",
      web_form_fields: { "auth" => { "type" => "query", "param_name" => "token" } }
    )

    Report::ApiSubmissionService.new(submission).deliver

    assert_requested request
    assert_equal "7", submission.reload.submission_reference
  end

  test "the generic handler sends a bearer token by default" do
    request = stub_request(:post, "https://abuse.example.test/report")
      .with(headers: { "Authorization" => "Bearer secret" })
      .to_return(status: 202)

    Report::ApiSubmissionService.new(submission_for(name: "Example Host", api_endpoint: "https://abuse.example.test/report")).deliver

    assert_requested request
  end

  test "the handler named on the contact wins over its name" do
    contact = create_test_abuse_contact(name: "Partner", method: :api, email: nil,
                                        api_endpoint: "https://x.example", web_form_fields: { "handler" => "urlscan" })

    assert_equal "urlscan", contact.handler_in(Report::ApiSubmissionService::HANDLERS)
  end

  test "the Yuri reason is short and names each source the way the vendor writes it" do
    @case = create_test_report_case(sources: [
      { "service" => "google_safe_browsing" }, { "service" => "openphish" }, { "service" => "ipqualityscore" }
    ])
    reason = nil
    request = stub_request(:post, "https://yuri.bots.lostluma.dev/phish/report")
      .with { |req| reason = JSON.parse(req.body)["reason"] }
      .to_return(status: 200, body: { accepted: true }.to_json, headers: { "Content-Type" => "application/json" })
    service = Report::ApiSubmissionService.new(submission_for(name: "FishFish"))

    service.stub(:domain_already_on_fishfish?, false) { service.deliver }

    assert_requested request
    assert_equal "Phishing, 95% confidence. Flagged by Google Safe Browsing, OpenPhish, and IPQualityScore. " \
                 "Case #{@case.case_number}: #{@case.public_url}", reason
  end

  test "the Yuri reason names only the sources that flagged the site" do
    @case = create_test_report_case(sources: [
      { "service" => "fish_fish", "verdict" => "phishing" },
      { "service" => "virustotal", "verdict" => "clean" },
      { "service" => "urlscan", "verdict" => "suspicious" }
    ])
    service = Report::ApiSubmissionService.new(submission_for(name: "FishFish"))

    assert_match "Flagged by FishFish and urlscan.io.", service.send(:yuri_reason)
  end

  test "the Yuri reason reads the older name and result source shape" do
    @case = create_test_report_case(sources: [
      { "name" => "openphish", "result" => "phishing" },
      { "name" => "pulsedive", "result" => { "verdict" => "clean" } }
    ])
    service = Report::ApiSubmissionService.new(submission_for(name: "FishFish"))

    assert_match "Flagged by OpenPhish.", service.send(:yuri_reason)
  end

  test "with no sources the Yuri reason says phish.directory flagged it" do
    @case = create_test_report_case(sources: [])
    service = Report::ApiSubmissionService.new(submission_for(name: "FishFish"))

    assert_match "Flagged by phish.directory.", service.send(:yuri_reason)
  end

  test "when FishFish cannot answer, the report goes ahead and the miss is logged" do
    log = StringIO.new
    service = Report::ApiSubmissionService.new(submission_for(name: "FishFish"), logger: Logger.new(log))
    failing = Object.new
    def failing.check_domain(_) = raise(Phish::BaseService::ServiceError, "down")

    Phish::FishFishService.stub(:new, failing) do
      assert_not service.send(:domain_already_on_fishfish?, "bad.example")
    end
    assert_match(/WARN.*Could not check FishFish for bad.example: down/, log.string)
  end
end
