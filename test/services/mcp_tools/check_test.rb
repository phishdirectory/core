# frozen_string_literal: true

require "test_helper"

class McpTools::CheckTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  setup do
    @user = create_test_user
  end

  def check(**arguments)
    mcp_call(McpTools::Check, user: @user, **arguments)
  end

  test "checks each kind and returns the api fields with the kind" do
    {
      "example.com" => [ "domain", :domain, "example.com" ],
      "https://example.com/login" => [ "url", :url, "https://example.com/login" ],
      "someone@example.com" => [ "email", :email, "someone@example.com" ],
      "+14155550100" => [ "phone_number", :phone_number, "+14155550100" ]
    }.each do |value, (kind, attribute, stored)|
      result = check(value: value)

      assert_not result.error?, mcp_text(result)
      data = result.structured_content
      assert_equal kind, data[:kind]
      assert_equal stored, data[attribute]
      assert_equal "unknown", data[:verdict]
      assert data[:id].present?
    end
  end

  test "detects the kind without kind" do
    {
      "http://example.com" => "url",
      "example.com/login" => "url",
      "Someone@Example.com" => "email",
      "+1 (415) 555-0100" => "phone_number",
      "Example.com" => "domain"
    }.each do |value, kind|
      assert_equal kind, check(value: value).structured_content[:kind], value
    end
  end

  test "kind overrides the detection" do
    data = check(value: "example.com", kind: "url").structured_content

    assert_equal "url", data[:kind]
    assert_equal "https://example.com", data[:url]
  end

  test "an invalid value is a tool error that names the kind tried and suggests kind" do
    result = check(value: "not a domain")

    assert result.error?
    assert_match(/domain/, mcp_text(result))
    assert_match(/kind/, mcp_text(result))
    assert_equal 0, Phish::Domain.count
  end

  test "an invalid value with a kind names that kind" do
    result = check(value: "example.com", kind: "email")

    assert result.error?
    assert_match(/email/, mcp_text(result))
  end

  test "a new or stale record is running and queues a check" do
    assert_enqueued_jobs 1, only: PhishCheckJob do
      data = check(value: "new.example.com").structured_content

      assert_equal "running", data[:check_status]
      assert_equal 30, data[:retry_after_seconds]
    end
  end

  test "a fresh verdict is done and queues nothing" do
    verdict = Verdict.create!(classification: "phishing", confidence_score: 0.9, sources: [])
    Phish::Domain.create!(domain: "fresh.example.com", verdict: verdict, last_checked_at: 1.minute.ago)

    assert_no_enqueued_jobs only: PhishCheckJob do
      data = check(value: "fresh.example.com").structured_content

      assert_equal "done", data[:check_status]
      assert_nil data[:retry_after_seconds]
      assert_equal "phishing", data[:verdict]
      assert_equal verdict.public_id, data[:verdict_id]
    end
  end

  test "the text form holds the same data" do
    result = check(value: "example.com")

    assert_equal result.structured_content.as_json, JSON.parse(mcp_text(result))
  end

  test "an argument that is not in the schema is a tool error" do
    result = check(value: "example.com", colour: "red")

    assert result.error?
    assert_match(/colour/, mcp_text(result))
  end

  test "a token without the check scope gets a tool error that says how to add it" do
    result = mcp_call(McpTools::Check, user: @user, scopes: [], value: "example.com")

    assert result.error?
    assert_match(/Check/, mcp_text(result))
    assert_match(/connect/i, mcp_text(result))
  end
end
