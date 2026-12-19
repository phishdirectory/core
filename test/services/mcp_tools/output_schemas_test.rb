# frozen_string_literal: true

require "test_helper"

# Calls every MCP tool and checks its structured result against the tool's
# output_schema, the same check an MCP client makes.
#
# The check is stricter than the published schema: an object that does not
# set additionalProperties takes no key that its schema does not name. So a
# new key in a result fails here until the schema names it, while clients
# still accept the new key.
class McpTools::OutputSchemasTest < ActiveSupport::TestCase
  MATCH = { "id" => "iok_1", "slug" => "kit-a", "title" => "Kit A", "tags" => [ "kit" ], "source" => "local",
            "severity" => "suspicious", "reference_urls" => [] }.freeze

  FULL_WHOIS = { domain: "example.com", registrar: "Registrar", registrar_url: "https://registrar.example",
                 registered_at: "2001-02-03T00:00:00Z", updated_at: "2026-01-02T00:00:00Z",
                 expires_at: "2027-02-03T00:00:00Z", nameservers: [ "ns1.example.com" ], status: [ "ok" ],
                 dnssec: true, source: "rdap" }.freeze

  setup do
    @user = create_test_user
  end

  def strict(node)
    case node
    when Hash
      node = node.transform_values { |value| strict(value) }
      node = node.merge(additionalProperties: false) if node.key?(:properties) && !node.key?(:additionalProperties)
      node
    when Array then node.map { |value| strict(value) }
    else node
    end
  end

  def schema_errors(tool, result)
    schemer = JSONSchemer.schema(strict(tool.output_schema.to_h).deep_stringify_keys, format: true)
    # The client gets JSON, so check the JSON form.
    schemer.validate(JSON.parse(result.structured_content.to_json)).map { |error| error.fetch("error") }
  end

  def assert_valid(tool, user: @user, scopes: [ "check" ], confirmed: false, **arguments)
    result = if confirmed
      mcp_confirmed_call(tool, user: user, scopes: scopes, **arguments)
    else
      mcp_call(tool, user: user, scopes: scopes, **arguments)
    end

    assert_not result.error?, "#{tool.name_value} failed: #{mcp_text(result)}"
    errors = schema_errors(tool, result)
    assert_empty errors, "#{tool.name_value}: #{errors.join("\n")}"
    result.structured_content
  end

  test "every tool has an output schema" do
    assert_empty McpTools.all.reject(&:output_schema).map(&:name_value)
  end

  test "the strict check finds a wrong type, a missing key and a key that the schema does not name" do
    result = MCP::Tool::Response.new([], structured_content: { feedback: 1, results: "x" })

    errors = schema_errors(McpTools::CheckBulk, result)

    assert errors.any? { |error| error.include?("invalid") }, errors.join("\n")
    assert errors.any? { |error| error.include?("feedback") }, errors.join("\n")
    assert errors.any? { |error| error.include?("results") }, errors.join("\n")
  end

  test "sparse data: new records of every kind, with no verdict" do
    [ "example.com", "https://example.com/a", "someone@example.com", "+14155550100" ].each do |value|
      assert_valid(McpTools::Check, value: value)
    end
    assert_valid(McpTools::CheckBulk, values: [ "example.com", "bad value", "+14155550100" ])

    record = Phish::Domain.create!(domain: "empty.example.com", last_checked_at: 1.hour.ago,
                                   verdict: Verdict.create!(classification: "unknown", sources: nil))
    assert_valid(McpTools::GetVerdict, verdict_id: record.verdict.public_id)

    sparse = { domain: "example.com", registrar: nil, registrar_url: nil, registered_at: nil, updated_at: nil,
               expires_at: nil, nameservers: [], status: [], dnssec: false, source: "whois" }
    Phish::DomainExpiryService.stub(:new, Struct.new(:answer) { def lookup(_domain) = answer }.new(sparse)) do
      assert_valid(McpTools::Whois, domain: "example.com")
    end

    assert_valid(McpTools::Feedback, category: "other", summary: "Short.")
  end

  test "full data: checked records of every kind with all their fields" do
    verdict = -> { Verdict.create!(classification: "phishing", confidence_score: 0.9, sources: []) }
    Phish::Domain.create!(domain: "full.example.com", verdict: verdict.call, last_checked_at: 1.minute.ago,
                          scam_category: "impersonation", scam_subcategory: "bank_financial")
    Phish::Url.create!(url: "https://bit.ly/abc", verdict: verdict.call, last_checked_at: 1.minute.ago,
                       expanded_url: "https://full.example.com/login")
    Phish::Email.create!(email: "full@example.com", verdict: verdict.call, last_checked_at: 1.minute.ago,
                         disposable: true, free_provider: false, deliverable: true, valid_mx: true, reputation_score: 0.2)
    Phish::PhoneNumber.create!(phone_number: "+14155550101", verdict: verdict.call, last_checked_at: 1.minute.ago,
                               phone_type: "mobile")

    [ "full.example.com", "https://bit.ly/abc", "full@example.com", "+14155550101" ].each do |value|
      data = assert_valid(McpTools::Check, value: value)
      assert_equal "done", data[:check_status]
    end
    assert_valid(McpTools::CheckBulk, values: [ "full.example.com", "full@example.com" ])

    record = Phish::Url.create!(url: "https://iok.example.com/login", last_checked_at: 1.minute.ago,
                                verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9,
                                                         metadata: { "trusted_source" => "Partner" },
                                                         sources: [ { "service" => "iok", "verdict" => "suspicious",
                                                                      "confidence" => 0.5, "matched_indicators" => [ MATCH ],
                                                                      "url" => "https://evidence.example" } ]))
    data = assert_valid(McpTools::GetVerdict, verdict_id: record.verdict.public_id)
    assert_equal "Kit A", data[:iok_matches].first.dig(:untrusted_content, :title),
                 "the text of a community IOK rule goes in untrusted_content"

    protected_domain = Phish::Domain.create!(domain: "kept.example.com", last_checked_at: 1.minute.ago,
                                             verdict: Verdict.create!(classification: "protected", confidence_score: 1.0, sources: []))
    Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: protected_domain.domain,
                              protected_by: create_test_user(access_level: :admin), reason: "Ours")
    assert_valid(McpTools::GetVerdict, value: protected_domain.domain)

    Phish::DomainExpiryService.stub(:new, Struct.new(:answer) { def lookup(_domain) = answer }.new(FULL_WHOIS)) do
      assert_valid(McpTools::Whois, domain: "example.com")
    end

    assert_valid(McpTools::Feedback, category: "wrong_result", summary: "Wrong.", tool: "pd_check_value",
                                     details: "Details.", blocked: true)
  end

  test "the review tools: an empty queue, a full item, a change and a declined change" do
    reviewer = create_test_user(access_level: :trusted)
    review = { user: reviewer, scopes: %w[check review] }

    data = assert_valid(McpTools::GetNextReview, **review)
    assert_nil data[:item_id]

    item = Phish::Url.create!(url: "https://review.example.com/login", last_checked_at: 1.minute.ago,
                              verdict: Verdict.create!(classification: "suspicious", confidence_score: 0.5,
                                                       sources: [ { "service" => "iok", "verdict" => "suspicious",
                                                                    "confidence" => 0.5, "matched_indicators" => [ MATCH ] } ]))
    assert_equal item.public_id, assert_valid(McpTools::GetNextReview, **review)[:item_id]

    assert_valid(McpTools::SkipReview, item_id: item.public_id, **review)
    declined = assert_valid(McpTools::Classify, confirmed: true, answer: mcp_confirmation("decline"),
                                                item_id: item.public_id, scam_category: "impersonation", **review)
    assert_equal "declined", declined[:not_changed]
    assert_valid(McpTools::Classify, confirmed: true, item_id: item.public_id, scam_category: "impersonation",
                                     scam_subcategory: "bank_financial", notes: "Notes.", **review)
    assert_valid(McpTools::MarkClean, confirmed: true, item_id: item.public_id, **review)
  end

  test "the case tools: an empty search, a full case and each change" do
    admin = create_test_user(access_level: :admin)
    cases = { user: admin, scopes: %w[check cases] }

    assert_empty assert_valid(McpTools::SearchCases, q: "nothing-matches", **cases)[:cases]

    kase = create_test_report_case
    bare = create_test_report_case
    submission = create_test_submission(kase, create_test_abuse_contact)
    submission.update_columns(status: "failed", last_error: "boom", sent_at: 1.hour.ago)
    kase.emails.create!(direction: "inbound", subject: "Re: report", body_html: "<p>Done</p>", from_address: "a@b.example")
    kase.emails.create!(direction: "outbound")

    assert_valid(McpTools::SearchCases, limit: 1, **cases)
    assert_valid(McpTools::GetCase, case_id: kase.public_id, **cases)
    assert_valid(McpTools::GetCase, case_number: bare.case_number, **cases)

    assert_valid(McpTools::RetrySubmission, confirmed: true, case_id: kase.public_id,
                                            submission_id: submission.public_id, **cases)
    declined = assert_valid(McpTools::EscalateCase, confirmed: true, answer: mcp_confirmation("decline"),
                                                    case_id: kase.public_id, **cases)
    assert_equal "declined", declined[:not_changed]
    assert_valid(McpTools::EscalateCase, confirmed: true, case_id: kase.public_id, **cases)
    assert_valid(McpTools::ResolveCase, confirmed: true, case_id: kase.public_id, **cases)
  end

  test "the protection tools: an empty list, a full list, an add and a remove" do
    admin = create_test_user(access_level: :admin)
    protections = { user: admin, scopes: %w[check protections] }

    assert_empty assert_valid(McpTools::ListProtections, **protections)[:protections]
    declined = assert_valid(McpTools::AddProtection, confirmed: true, answer: mcp_confirmation("decline"),
                                                     value: "example.org", **protections)
    assert_nil declined[:protection_id]

    added = assert_valid(McpTools::AddProtection, confirmed: true, value: "example.org", reason: "Ours", **protections)
    Phish::Protection.create!(protectable_type: "Phish::Url", protectable_value: "https://example.net/a",
                              protected_by: admin)
    assert_equal 2, assert_valid(McpTools::ListProtections, limit: 1, **protections)[:protections].size + 1
    assert_valid(McpTools::RemoveProtection, confirmed: true, protection_id: added[:protection_id], **protections)
  end

  test "the IOK tools: an empty search, a full search and a change" do
    Iok::Indicator.with_discarded.delete_all
    admin = create_test_user(access_level: :admin)
    iok = { user: admin, scopes: %w[check iok] }

    assert_empty assert_valid(McpTools::SearchIokIndicators, **iok)[:indicators]

    detection = { "marker" => { "html|contains" => "kit-marker" }, "condition" => "marker" }
    indicator = Iok::Indicator.create!(slug: "kit-a", title: "Kit A", detection: detection, content_digest: "d")
    Iok::Indicator.create!(slug: "kit-b", title: "Kit B", detection: detection, content_digest: "e",
                           severity_override: "suspicious", source: "local")
    assert_valid(McpTools::SearchIokIndicators, limit: 1, **iok)
    assert_valid(McpTools::UpdateIokIndicator, confirmed: true, indicator_id: indicator.public_id,
                                               enabled: false, severity_override: "informational", **iok)
    assert_valid(McpTools::UpdateIokIndicator, confirmed: true, answer: mcp_confirmation("cancel"),
                                               indicator_id: indicator.public_id, severity_override: nil, **iok)
  end
end
