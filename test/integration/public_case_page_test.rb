# frozen_string_literal: true

require "test_helper"

class PublicCasePageTest < ActionDispatch::IntegrationTest
  setup do
    @domain = Phish::Domain.create!(domain: "public-case-#{SecureRandom.hex(4)}.com")
    @verdict = Verdict.create!(
      classification: "phishing",
      confidence_score: 0.97,
      scam_category: "financial_crypto",
      scam_subcategory: "fake_exchange",
      sources: [
        { "service" => "urlscan", "verdict" => "phishing", "confidence" => 0.9,
          "reference" => "scan-uuid", "url" => "https://urlscan.io/result/scan-uuid/", "link_kind" => "exact" },
        { "service" => "virustotal", "verdict" => "phishing", "confidence" => 0.8,
          "url" => "https://www.virustotal.com/gui/domain/x.com", "link_kind" => "lookup" },
        { "service" => "walshy", "verdict" => "clean", "confidence" => 0.4 },
        { "service" => "evil", "verdict" => "phishing", "url" => "javascript:alert(1)", "link_kind" => "exact" }
      ]
    )
    @report_case = Report::Case.create!(
      reportable: @domain,
      verdict_snapshot: @verdict,
      confidence_at_creation: 0.97,
      notes: "INTERNAL ANALYST NOTE",
      domain_info: {
        "registrar_name" => "Example Registrar",
        "hosting_provider" => "Example Host",
        "registrar_abuse_email" => "abuse@registrar.example",
        "dns_records" => { "TXT" => [ "SECRET TXT RECORD" ] }
      }
    )
    contact = create_test_abuse_contact(name: "Example Registrar Abuse", contact_type: :registrar,
                                        email: "abuse@registrar.example")
    submission = create_test_submission(@report_case, contact)
    submission.update_columns(last_error: "SECRET ENDPOINT FAILURE", response_body: "SECRET RESPONSE BODY")
    @report_case.emails.create!(direction: "inbound", from_address: "abuse@registrar.example",
                                subject: "SECRET CASE EMAIL", body_text: "SECRET CASE EMAIL BODY")
  end

  def visit_case
    get public_case_path(token: @report_case.public_token)
  end

  test "shows the case to anyone with the link" do
    visit_case

    assert_response :success
    assert_includes response.body, @domain.domain
    assert_includes response.body, @report_case.case_number
  end

  test "a URL case shows the URL as the heading and its domain below" do
    url = Phish::Url.create!(url: "https://login-#{SecureRandom.hex(3)}.example/verify")
    url_case = Report::Case.create!(reportable: url, verdict_snapshot: @verdict, confidence_at_creation: 0.9)

    get public_case_path(token: url_case.public_token)

    assert_response :success
    assert_select "h1", text: url.url
    assert_select "p", text: /Domain:\s*#{Regexp.escape(url.domain)}/
  end

  test "shows each source with its verdict and evidence link" do
    visit_case

    assert_includes response.body, "Urlscan"
    assert_includes response.body, "Walshy"
    assert_includes response.body, "https://urlscan.io/result/scan-uuid/"
    assert_includes response.body, "View this scan"
    assert_includes response.body, "Look up on Virustotal"
  end

  test "drops an evidence link that is not http" do
    visit_case

    assert_not_includes response.body, "javascript:alert"
  end

  test "shows the scam type" do
    visit_case

    assert_includes response.body, "Financial &amp; Crypto Scams / Fake Exchange"
  end

  test "falls back to the record's scam type when the snapshot has none" do
    @verdict.update!(scam_category: nil, scam_subcategory: nil)
    @domain.update_columns(scam_category: "financial_crypto", scam_subcategory: nil)

    visit_case

    assert_includes response.body, "Financial &amp; Crypto Scams"
  end

  test "shows the registrar and who the case was reported to" do
    visit_case

    assert_includes response.body, "Example Registrar"
    assert_includes response.body, "Example Registrar Abuse"
  end

  test "a trusted source feed is not named" do
    @verdict.update!(sources: [ { "service" => "service:Acme Partner Feed", "verdict" => "phishing", "confidence" => 1.0 } ])

    visit_case

    assert_not_includes response.body, "Acme"
    assert_not_includes response.body, "service:"
    assert_includes response.body, "Trusted partner feed"
  end

  test "takedown progress shows only pending, sent, acknowledged and resolved" do
    statuses = { "queued" => "Pending Host", "failed" => "Failed Host", "skipped" => "Skipped Host", "acknowledged" => "Acked Host" }
    statuses.each do |status, name|
      submission = create_test_submission(@report_case, create_test_abuse_contact(name: name))
      submission.update_columns(status: status)
    end

    visit_case

    assert_includes response.body, "Pending Host"
    assert_includes response.body, "Acked Host"
    assert_includes response.body, "Acknowledged"
    assert_not_includes response.body, "Failed Host"
    assert_not_includes response.body, "Skipped Host"
    assert_not_includes response.body, "Queued"
    assert_not_includes response.body, ">Failed<"
  end

  test "never shows abuse addresses, errors, responses, case emails, notes or unlisted lookup data" do
    visit_case

    assert_not_includes response.body, "abuse@registrar.example"
    assert_not_includes response.body, "SECRET ENDPOINT FAILURE"
    assert_not_includes response.body, "SECRET RESPONSE BODY"
    assert_not_includes response.body, "SECRET CASE EMAIL"
    assert_not_includes response.body, "SECRET TXT RECORD"
    assert_not_includes response.body, "INTERNAL ANALYST NOTE"
  end

  test "keeps the token out of search engines, referers and analytics" do
    # Ahoy ignores the default test user agent as a bot.
    browser = { "User-Agent" => "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36" }
    get root_path, headers: browser
    assert Ahoy::Visit.exists?, "other pages still record a visit"
    Ahoy::Visit.delete_all
    cookies.delete("ahoy_visit")

    get public_case_path(token: @report_case.public_token), headers: browser

    assert_equal "noindex, nofollow", response.headers["X-Robots-Tag"]
    assert_equal "no-referrer", response.headers["Referrer-Policy"]
    assert_equal "no-store", response.headers["Cache-Control"]
    assert_not Ahoy::Visit.where("landing_page LIKE ?", "%#{@report_case.public_token}%").exists?
  end

  test "an unknown token is a 404 with the same headers" do
    get public_case_path(token: SecureRandom.hex(16))

    assert_response :not_found
    assert_includes response.body, "Case not found"
    assert_equal "noindex, nofollow", response.headers["X-Robots-Tag"]
    assert_equal "no-referrer", response.headers["Referrer-Policy"]
    assert_equal "no-store", response.headers["Cache-Control"]
  end

  test "a malformed token is a 404" do
    get "/case/not-a-token"

    assert_response :not_found
  end

  test "a withdrawn case is a 404" do
    @report_case.discard!

    visit_case

    assert_response :not_found
  end

  test "a case whose site was removed is a 404" do
    @domain.discard!

    visit_case

    assert_response :not_found
  end

  test "a case whose site is now clean or protected is a 404" do
    @domain.update!(verdict: Verdict.create!(classification: "clean", confidence_score: 0.9))
    visit_case
    assert_response :not_found

    @domain.update!(verdict: Verdict.create!(classification: "protected", confidence_score: 1.0))
    visit_case
    assert_response :not_found
  end

  test "a URL case is a 404 once its domain is cleared or protected" do
    url = Phish::Url.create!(url: "https://#{@domain.domain}/login")
    url_case = Report::Case.create!(reportable: url, verdict_snapshot: @verdict, confidence_at_creation: 0.9)
    get public_case_path(token: url_case.public_token)
    assert_response :success

    @domain.update!(verdict: Verdict.create!(classification: "clean", confidence_score: 0.9))
    get public_case_path(token: url_case.public_token)
    assert_response :not_found
  end

  test "a URL case is a 404 when its domain is on the protected list, with or without a domain record" do
    host = "listed-#{SecureRandom.hex(3)}.example"
    url_case = Report::Case.create!(reportable: Phish::Url.create!(url: "https://#{host}/login"),
                                    verdict_snapshot: @verdict, confidence_at_creation: 0.9)
    Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: host,
                              reason: "ours", protected_by: create_test_user(access_level: :admin))

    get public_case_path(token: url_case.public_token)

    assert_response :not_found
  end

  test "a case whose site is on the protected list is a 404" do
    Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: @domain.domain,
                              reason: "ours", protected_by: create_test_user(access_level: :admin))

    visit_case

    assert_response :not_found
  end

  test "only an admin can rotate the link" do
    token = @report_case.public_token

    post rotate_public_link_admin_report_case_path(@report_case)
    sign_in(create_test_user(access_level: :user))
    post rotate_public_link_admin_report_case_path(@report_case)

    assert_equal token, @report_case.reload.public_token
  end

  test "a rotated token stops working" do
    old_token = @report_case.public_token
    @report_case.rotate_public_token!

    get public_case_path(token: old_token)
    assert_response :not_found

    visit_case
    assert_response :success
  end

  test "renders a verdict stored before evidence links" do
    @verdict.update!(sources: [ { "name" => "fish_fish", "result" => "phishing" } ])

    visit_case

    assert_response :success
    assert_includes response.body, "Fish Fish"
  end

  test "renders a case with no sources" do
    @verdict.update!(sources: [])

    visit_case

    assert_response :success
    assert_includes response.body, "No per-source results"
  end

  test "an open dispute shows on the page" do
    email = @report_case.emails.create!(direction: "inbound", from_address: "owner@site.example")
    Report::CaseDispute.open_or_continue!(@report_case, email)

    get public_case_path(token: @report_case.public_token)

    assert_response :success
    assert_includes response.body, "Someone disputed this classification"
    assert_not_includes response.body, "owner@site.example"
  end
end
