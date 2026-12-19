# frozen_string_literal: true

require "test_helper"

# A FishFish reviewer reads the reason in a Discord embed, so its text is
# worth asserting on directly.
class Report::FishfishSubmissionTest < ActiveSupport::TestCase
  setup do
    @case = create_test_report_case(
      confidence: 0.97,
      sources: [
        { "service" => "fish_fish", "verdict" => "phishing", "confidence" => 0.99 },
        { "service" => "virustotal", "verdict" => "phishing", "confidence" => 0.88 },
        { "service" => "walshy", "verdict" => "clean", "confidence" => 0.4 }
      ]
    )
    @contact = create_test_abuse_contact(name: "FishFish (Yuri)", contact_type: :security_vendor, method: :api,
                                         email: nil, api_key: "secret")
  end

  def reason
    submission = create_test_submission(@case, @contact)
    sent = nil
    request = stub_request(:post, "https://yuri.bots.lostluma.dev/phish/report")
      .with { |req| sent = JSON.parse(req.body)["reason"] }
      .to_return(status: 200, body: { accepted: true }.to_json, headers: { "Content-Type" => "application/json" })

    not_listed = Object.new
    def not_listed.check_domain(_) = nil
    Phish::FishFishService.stub(:new, not_listed) { Report::ApiSubmissionService.new(submission).deliver }

    assert_requested request
    sent
  end

  test "the reason links the public case page and names the case" do
    assert_equal "Phishing, 97% confidence. Flagged by FishFish and VirusTotal. " \
                 "Case #{@case.case_number}: #{@case.public_url}", reason
  end

  test "reports go to the phish.directory thread" do
    submission = create_test_submission(@case, @contact)
    request = stub_request(:post, "https://yuri.bots.lostluma.dev/phish/report")
      .with { |req| JSON.parse(req.body)["thread"] == "phish.directory" }
      .to_return(status: 200, body: { accepted: true }.to_json, headers: { "Content-Type" => "application/json" })

    not_listed = Object.new
    def not_listed.check_domain(_) = nil
    Phish::FishFishService.stub(:new, not_listed) { Report::ApiSubmissionService.new(submission).deliver }

    assert_requested request
  end

  test "the reason fits a Discord embed field" do
    assert_operator reason.size, :<=, 1024
  end

  test "the generic handler sends the public case page as it is when sent" do
    contact = create_test_abuse_contact(name: "Example Host", method: :api, email: nil, api_key: "secret",
                                        api_endpoint: "https://abuse.example.test/report")
    submission = create_test_submission(@case, contact)
    @case.rotate_public_token!
    request = stub_request(:post, "https://abuse.example.test/report")
      .with { |req| JSON.parse(req.body)["evidence_url"] == @case.public_url }
      .to_return(status: 202)

    Report::ApiSubmissionService.new(submission).deliver

    assert_requested request
  end

  test "a mapped case_url field gets the public case page as it is when sent" do
    contact = create_test_abuse_contact(name: "Mapped Host", method: :api, email: nil, api_key: "secret",
                                        api_endpoint: "https://abuse.example.test/mapped",
                                        web_form_fields: { "payload_mapping" => { "link" => "case_url", "site" => "domain" } })
    submission = create_test_submission(@case, contact)
    @case.rotate_public_token!
    request = stub_request(:post, "https://abuse.example.test/mapped")
      .with { |req| JSON.parse(req.body) == { "link" => @case.public_url, "site" => @case.domain_name } }
      .to_return(status: 202)

    Report::ApiSubmissionService.new(submission).deliver

    assert_requested request
  end
end
