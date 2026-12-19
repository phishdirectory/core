# frozen_string_literal: true

require "test_helper"

class Report::FishfishScopeTest < ActiveSupport::TestCase
  class TestableClefService < Phish::ClefService
    private

    def credentials = { api_token: "test_token", account_id: "acct123" }
  end

  CLEF_URL = "https://api.cloudflare.com/client/v4/accounts/acct123/ai/run/@cf/cloudflare/clef-2"
  YURI_URL = "https://yuri.bots.lostluma.dev/phish/report"
  PAGE = <<~HTML
    <html>
      <head><title>Steam Community</title><script>var hidden = "do not send";</script></head>
      <body><h1>Sign in</h1><p>Log in to claim your gift.</p></body>
    </html>
  HTML

  setup do
    Rails.cache.clear
    Flipper.enable(:fishfish_scope)
    @case = create_test_report_case
    @contact = create_test_abuse_contact(name: "FishFish (Yuri)", contact_type: :security_vendor, method: :api,
                                         email: nil, api_key: "secret")
    @submission = create_test_submission(@case, @contact)
    @page = stub_request(:get, "https://#{@case.domain_name}/")
      .to_return(status: 200, body: PAGE, headers: { "Content-Type" => "text/html" })
    @yuri = stub_request(:post, YURI_URL)
      .to_return(status: 200, body: { accepted: true }.to_json, headers: { "Content-Type" => "application/json" })
  end

  teardown { Flipper.disable(:fishfish_scope) }

  def stub_clef(probability, target: "gaming")
    stub_request(:post, CLEF_URL).to_return(
      status: 200,
      body: { success: true, result: { answers: { in_scope: { noul: probability }, target: { choice: target } } } }.to_json,
      headers: { "Content-Type" => "application/json" }
    )
  end

  def deliver
    not_listed = Object.new
    def not_listed.check_domain(_) = nil

    Phish::ClefService.stub(:new, TestableClefService.new) do
      Phish::FishFishService.stub(:new, not_listed) { Report::ApiSubmissionService.new(@submission).deliver }
    end
  end

  test "a site in scope goes to FishFish" do
    stub_clef(0.93)

    assert_equal :sent, deliver
    assert_requested @yuri
  end

  test "a site out of scope is skipped and the answer is kept" do
    stub_clef(0.04, target: "delivery")

    assert_equal :skipped, deliver
    assert_not_requested @yuri

    kept = JSON.parse(@submission.reload.response_body)
    assert_equal "out_of_fishfish_scope", kept["reason"]
    assert_equal({ "in_scope" => false, "probability" => 0.04, "target" => "delivery", "page_read" => true }, kept["scope"])
  end

  test "a site Clef is not sure about is skipped" do
    stub_clef(0.49)

    assert_equal :skipped, deliver
    assert_not_requested @yuri
  end

  test "Clef gets the URL, the title and the visible text, without scripts" do
    clef = stub_clef(0.9).with do |request|
      body = JSON.parse(request.body)
      state = body["state"]

      body["questions"].keys == %w[in_scope target] &&
        state.include?("URL: https://#{@case.domain_name}") &&
        state.include?("Page title: Steam Community") &&
        state.include?("Log in to claim your gift.") &&
        state.exclude?("do not send")
    end

    deliver

    assert_requested clef
  end

  test "a page that cannot be read is judged from its URL" do
    remove_request_stub(@page)
    stub_request(:get, "https://#{@case.domain_name}/").to_timeout
    clef = stub_clef(0.8).with { |request| JSON.parse(request.body)["state"].include?("The page could not be read") }

    assert_equal :sent, deliver
    assert_requested clef
  end

  test "nothing goes to FishFish when Clef fails" do
    stub_request(:post, CLEF_URL).to_return(status: 500)

    assert_raises(Phish::BaseService::ServiceError) { deliver }
    assert_not_requested @yuri
  end

  test "a token that may not run Workers AI says which permission it needs" do
    stub_request(:post, CLEF_URL).to_return(status: 401)

    error = assert_raises(Report::BaseService::ServiceError) { deliver }
    assert_includes error.message, "Workers AI: Read"
    assert_not_requested @yuri
  end

  test "the job keeps a failed scope check for a retry and sends nothing" do
    stub_request(:post, CLEF_URL).to_return(status: 500)
    @case.start_submitting!

    Phish::ClefService.stub(:new, TestableClefService.new) { Report::SubmitReportJob.perform_now(@submission.id) }

    assert_predicate @submission.reload, :queued?
    assert_predicate @submission.next_retry_at, :present?
    assert_not_requested @yuri
  end

  test "the job skips a submission that is out of scope" do
    stub_clef(0.02, target: "finance")
    @case.start_submitting!

    Phish::ClefService.stub(:new, TestableClefService.new) { Report::SubmitReportJob.perform_now(@submission.id) }

    assert_predicate @submission.reload, :skipped?
    assert_not_requested @yuri
  end

  test "with the flag off every report goes to FishFish and Clef is not asked" do
    Flipper.disable(:fishfish_scope)

    assert_equal :sent, deliver
    assert_requested @yuri
    assert_not_requested :post, CLEF_URL
    assert_not_requested @page
  end

  test "another vendor is never checked for scope" do
    contact = create_test_abuse_contact(name: "Netcraft", contact_type: :security_vendor, method: :api, email: nil)
    submission = create_test_submission(@case, contact)
    netcraft = stub_request(:post, "https://report.netcraft.com/api/v3/report/urls")
      .to_return(status: 200, body: { uuid: "abc" }.to_json, headers: { "Content-Type" => "application/json" })

    assert_equal :sent, Report::ApiSubmissionService.new(submission).deliver
    assert_requested netcraft
    assert_not_requested :post, CLEF_URL
  end
end
