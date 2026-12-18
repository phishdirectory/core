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
    @case.verdict_snapshot.update!(scam_category: "financial_crypto", scam_subcategory: "fake_exchange")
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
    text = reason

    assert_includes text, "Case #{@case.case_number}: #{@case.public_url}"
    assert_includes text, "Verdict: Phishing at 97% confidence."
  end

  test "the reason names the scam type" do
    assert_includes reason, "Type: Financial & Crypto Scams / Fake Exchange."
  end

  test "the reason names each source with its verdict" do
    text = reason

    assert_includes text, "fish_fish (phishing)"
    assert_includes text, "walshy (clean)"
  end

  test "without a scam type there is no type line" do
    @case.verdict_snapshot.update!(scam_category: nil, scam_subcategory: nil)

    assert_not_includes reason, "Type:"
  end

  test "a long source list is cut short" do
    @case.verdict_snapshot.update!(sources: (1..10).map { |i| { "service" => "svc#{i}", "verdict" => "phishing" } })

    assert_includes reason, "and 4 more"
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
end
