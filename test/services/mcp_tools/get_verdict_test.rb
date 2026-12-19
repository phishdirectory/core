# frozen_string_literal: true

require "test_helper"

class McpTools::GetVerdictTest < ActiveSupport::TestCase
  MATCH = { "id" => "iok_1", "slug" => "kit-a", "title" => "Kit A", "tags" => [ "kit" ], "source" => "phish-report",
            "severity" => "malicious", "reference_urls" => [ "https://example.com/ref" ] }.freeze

  setup do
    @user = create_test_user
  end

  def get_verdict(**arguments)
    mcp_call(McpTools::GetVerdict, user: @user, **arguments)
  end

  def url_with_verdict(sources:, metadata: {}, classification: "phishing")
    verdict = Verdict.create!(classification: classification, confidence_score: 0.9, sources: sources, metadata: metadata)
    Phish::Url.create!(url: "https://bad-#{SecureRandom.hex(3)}.example.com/login", verdict: verdict,
                       last_checked_at: 1.hour.ago)
  end

  test "lists the sources and the iok matches of a verdict by its id" do
    record = url_with_verdict(sources: [
      { "service" => "virustotal", "verdict" => "phishing", "confidence" => 0.8, "url" => "https://vt.example/x" },
      { "service" => "iok", "verdict" => "phishing", "confidence" => 0.9, "matched_indicators" => [ MATCH ] }
    ])

    result = get_verdict(verdict_id: record.verdict.public_id)

    assert_not result.error?, mcp_text(result)
    data = result.structured_content
    assert_equal record.verdict.public_id, data[:verdict_id]
    assert_equal record.url, data[:value]
    assert_equal "url", data[:kind]
    assert_equal "phishing", data[:classification]
    assert_equal [ { service: "virustotal", verdict: "phishing", confidence: 0.8, evidence_url: "https://vt.example/x" },
                   { service: "iok", verdict: "phishing", confidence: 0.9, evidence_url: nil } ], data[:sources]
    assert_equal [ { slug: "kit-a", severity: "malicious",
                     untrusted_content: { title: "Kit A", tags: [ "kit" ], reference_urls: [ "https://example.com/ref" ] } } ],
                 data[:iok_matches]
    assert_nil data[:protection]
    assert_nil data[:trusted_source]
  end

  test "a verdict without stored iok matches has null iok_matches, and the text says so" do
    record = url_with_verdict(sources: [ { "service" => "virustotal", "verdict" => "phishing", "confidence" => 0.8 } ])

    result = get_verdict(verdict_id: record.verdict.public_id)

    assert_nil result.structured_content[:iok_matches]
    assert result.content.any? { |item| item[:text].to_s.include?("No IOK") }
  end

  test "finds the verdict by value, with the kind detected or given" do
    record = url_with_verdict(sources: [])

    assert_equal record.verdict.public_id, get_verdict(value: record.url).structured_content[:verdict_id]
    assert_equal record.verdict.public_id, get_verdict(value: record.url, kind: "url").structured_content[:verdict_id]
  end

  def trusted_record
    url_with_verdict(sources: [ { "service" => "service:Partner", "verdict" => "phishing", "confidence" => 1.0 } ],
                     metadata: { "trusted_source" => "service:Partner" })
  end

  test "names the trusted source that set the verdict to a trusted account" do
    record = trusted_record
    @user = create_test_user(access_level: :trusted)

    data = get_verdict(verdict_id: record.verdict.public_id).structured_content

    assert_equal "service:Partner", data[:trusted_source]
    assert_equal [ "service:Partner" ], data[:sources].map { |source| source[:service] }
  end

  test "hides the name of the trusted partner from a user account" do
    record = trusted_record

    result = get_verdict(verdict_id: record.verdict.public_id)

    data = result.structured_content
    assert_equal PublicCasesController::TRUSTED_SOURCE_LABEL, data[:trusted_source]
    assert_equal [ PublicCasesController::TRUSTED_SOURCE_LABEL ], data[:sources].map { |source| source[:service] }
    assert_not_includes mcp_text(result), "Partner\""
  end

  test "names the protection that set the verdict" do
    record = Phish::Domain.create!(domain: "safe.example.com", last_checked_at: 1.hour.ago,
                                   verdict: Verdict.create!(classification: "protected", confidence_score: 1.0, sources: []))
    protection = Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: "safe.example.com",
                                           protected_by: create_test_user(access_level: :admin), reason: "Our own site")

    data = get_verdict(value: "safe.example.com").structured_content

    assert_equal({ protection_id: protection.public_id, reason: "Our own site" }, data[:protection])
  end

  test "an unknown verdict id, or one with another prefix, is not found" do
    record = url_with_verdict(sources: [])

    [ "vrd_doesnotexist", "dom_#{record.verdict.public_id.delete_prefix('vrd_')}", record.public_id ].each do |id|
      result = get_verdict(verdict_id: id)

      assert result.error?, id
      assert_match(/not found/i, mcp_text(result))
    end
  end

  test "a value with no record or no verdict is not found and points to pd_check_value" do
    Phish::Domain.create!(domain: "unchecked.example.com")

    [ "never.example.com", "unchecked.example.com" ].each do |value|
      result = get_verdict(value: value)

      assert result.error?, value
      assert_match(/pd_check_value/, mcp_text(result))
    end
  end

  test "needs verdict_id or value, not both and not neither" do
    record = url_with_verdict(sources: [])

    assert get_verdict.error?
    assert get_verdict(verdict_id: record.verdict.public_id, value: record.url).error?
  end
end
