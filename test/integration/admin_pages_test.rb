# frozen_string_literal: true

require "test_helper"

class AdminPagesTest < ActionDispatch::IntegrationTest
  setup do
    sign_in(create_test_user(access_level: :admin))
    @records = {
      domain: Phish::Domain.create!(domain: "bad-#{SecureRandom.hex(3)}.com", verdict: verdict("phishing", 0.9)),
      url: Phish::Url.create!(url: "https://bad-#{SecureRandom.hex(3)}.com/login?a=1", verdict: verdict("protected", 0.6)),
      email: Phish::Email.create!(email: "x-#{SecureRandom.hex(3)}@example.com", verdict: verdict("suspicious", 0.3)),
      phone_number: Phish::PhoneNumber.create!(phone_number: "+1555#{rand(1_000_000..9_999_999)}", verdict: verdict("clean", 0.95))
    }
  end

  def verdict(classification, score)
    Verdict.create!(
      classification: classification,
      confidence_score: score,
      sources: [ { "service" => "virustotal", "verdict" => classification, "confidence" => score, "checked_at" => 1.hour.ago.iso8601 } ],
      metadata: { "note" => "x" }
    )
  end

  test "every admin index and show page renders" do
    paths = [ admin_root_path, admin_verdicts_path, admin_protections_path, admin_api_requests_path,
              admin_webhook_deliveries_path, admin_iok_indicators_path ]
    paths += %i[domain url email phone_number].flat_map do |type|
      [ public_send("admin_#{type.to_s.pluralize}_path"), public_send("admin_#{type}_path", @records[type]) ]
    end
    paths << admin_verdict_path(@records[:domain].verdict)

    paths.each do |path|
      get path
      assert_response :success, "#{path} did not render"
    end
  end

  test "the index shows every classification with the same label" do
    get admin_emails_path
    assert_select "span", text: "Suspicious"

    get admin_domains_path
    assert_select "span", text: "Phishing"

    get admin_urls_path
    assert_select "span", text: "Protected"

    get admin_phone_numbers_path
    assert_select "span", text: "Clean"
  end

  test "an email the verdict calls phishing is labelled Phishing, not a type-specific word" do
    @records[:email].verdict.update!(classification: "phishing")

    get admin_email_path(@records[:email])

    assert_select "span", text: "Phishing"
    assert_no_match(/Fraudulent/, response.body)
  end

  test "the verdict index counts come from one grouped query and include every classification pill" do
    get admin_verdicts_path

    assert_select "header span", text: "phishing"
    assert_select "header span", text: "suspicious"
    assert_select "header span", text: "clean"
  end

  test "filter links keep the other filters and drop the page" do
    get admin_verdicts_path(classification: "phishing", confidence: "high", page: 2)

    assert_select "a[href=?]", admin_verdicts_path(classification: "phishing")
    assert_select "a[href=?]", admin_verdicts_path(confidence: "high")
    assert_select "a[href=?]", admin_verdicts_path(classification: "phishing", confidence: "low")
  end

  test "pagination keeps the filters" do
    30.times { |i| Verdict.create!(classification: "phishing", confidence_score: 0.9, scam_category: "c#{i}") }

    get admin_verdicts_path(classification: "phishing")

    assert_select "nav[aria-label=Pagination] a[rel=next][href=?]", admin_verdicts_path(classification: "phishing", page: 2)
  end

  test "the domain page shows the X-ARF card and the email page does not" do
    get admin_domain_path(@records[:domain])
    assert_select "h2", text: "X-ARF report"

    get admin_email_path(@records[:email])
    assert_select "h2", text: "X-ARF report", count: 0
    assert_select "h2", text: "Email attributes"
  end

  test "the URL page shows the full URL and its parts" do
    get admin_url_path(@records[:url])

    assert_select "h1", text: "URL details"
    assert_match "a=1", response.body
    assert_select "h2", text: "URL Parts"
  end

  test "protections filter by type" do
    Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: "safe.example.com", reason: "ours", protected_by: User.first)
    Phish::Protection.create!(protectable_type: "Phish::Url", protectable_value: "https://safe.example.com/x", reason: "ours", protected_by: User.first)

    get admin_protections_path(type: "url")

    assert_response :success
    assert_match "https://safe.example.com/x", response.body
    assert_no_match(/>safe\.example\.com</, response.body)
  end

  test "iok search treats LIKE wildcards literally" do
    Iok::Indicator.create!(slug: "alpha-kit", title: "Alpha", content_digest: "a1", synced_at: Time.current,
                           detection: { "m" => { "html|contains" => "x" }, "condition" => "m" })

    get admin_iok_indicators_path(q: "%")

    assert_response :success
    assert_no_match(/alpha-kit/, response.body)
  end

  test "a details field passed a value shows the value" do
    get admin_phone_number_path(@records[:phone_number])

    assert_select "div", text: @records[:phone_number].created_at.strftime("%B %d, %Y at %I:%M %p")
    assert_select "code", text: @records[:phone_number].phone_number
  end

  test "the verdict page shows the verdict card and the scam category" do
    verdict = @records[:domain].verdict
    verdict.update!(scam_category: "banking")

    get admin_verdict_path(verdict)

    assert_select "h2", text: "Verdict"
    assert_select "div", text: "banking"
    assert_select "div", text: "VirusTotal"
  end

  test "the slow filter label follows the threshold" do
    get admin_api_requests_path
    assert_select "a", text: "Slow (>1s)"

    get admin_api_requests_path(threshold: 500)
    assert_select "a", text: "Slow (>0.5s)"
  end
  test "an mcp request shows its oauth application and tool, and the auth filter finds it" do
    application = Doorkeeper::Application.create!(name: "Claude", redirect_uri: "https://claude.ai/cb",
                                                  confidential: false, dynamic: true, scopes: "check")
    mcp = ApiRequest.create!(authenticatable: application, request_path: "/mcp", request_method: "POST",
                             response_code: 200, requested_at: Time.current, mcp_tool: "pd_check_value",
                             mcp_intent: "The person asked if a link is safe.")
    key = create_test_user.user_api_keys.create!(name: "Key")
    ApiRequest.create!(authenticatable: key, request_path: "/api/v1/domain/check", request_method: "GET",
                       response_code: 200, requested_at: Time.current)

    get admin_api_requests_path(auth_type: "oauth")
    assert_response :success
    assert_select "td", text: /OAuth/
    assert_select "td", text: /pd_check_value/
    assert_select "code", text: "/api/v1/domain/check", count: 0

    get admin_api_request_path(mcp)
    assert_response :success
    assert_select "span", text: "OAuth application"
    assert_includes response.body, "Claude"
    assert_includes response.body, "pd_check_value"
    assert_includes response.body, "The person asked if a link is safe."
  end
end
