# frozen_string_literal: true

require "test_helper"

class McpTools::CheckBulkTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  setup do
    @user = create_test_user
  end

  def check_bulk(**arguments)
    mcp_call(McpTools::CheckBulk, user: @user, **arguments)
  end

  test "checks values of mixed kinds and keeps the input order" do
    result = check_bulk(values: [ "+14155550100", "example.com", "https://example.com/login", "someone@example.com" ])

    assert_not result.error?, mcp_text(result)
    data = result.structured_content
    assert_equal %w[phone_number domain url email], data[:results].map { |entry| entry[:kind] }
    assert_equal [ "+14155550100", "example.com", "https://example.com/login", "someone@example.com" ],
                 data[:results].map { |entry| entry[entry[:kind].to_sym] }
    assert_empty data[:invalid]
  end

  test "invalid values are listed with a reason, and the valid values are still checked" do
    data = check_bulk(values: [ "not a domain", "example.com" ]).structured_content

    assert_equal [ "example.com" ], data[:results].map { |entry| entry[:domain] }
    assert_equal 1, data[:invalid].size
    assert_equal "not a domain", data[:invalid].first[:value]
    assert_match(/domain/, data[:invalid].first[:reason])
    assert_match(/kind/, data[:invalid].first[:reason])
  end

  test "kind applies to every value" do
    data = check_bulk(values: [ "example.com", "example.org" ], kind: "url").structured_content

    assert_equal [ "https://example.com", "https://example.org" ], data[:results].map { |entry| entry[:url] }
  end

  test "a value given twice gives one result" do
    data = check_bulk(values: [ "example.com", "EXAMPLE.com" ]).structured_content

    assert_equal 1, data[:results].size
  end

  test "more than 100 values is a tool error" do
    result = check_bulk(values: Array.new(101) { |i| "site#{i}.example.com" })

    assert result.error?
    assert_match(/100/, mcp_text(result))
    assert_equal 0, Phish::Domain.count
  end

  test "100 values of mixed kinds are allowed" do
    values = Array.new(50) { |i| "site#{i}.example.com" } + Array.new(50) { |i| "user#{i}@example.com" }

    data = check_bulk(values: values).structured_content

    assert_equal 100, data[:results].size
  end

  test "an empty list is a tool error" do
    assert check_bulk(values: []).error?
  end

  test "check_status is per value" do
    Phish::Domain.create!(domain: "fresh.example.com", last_checked_at: 1.minute.ago,
                          verdict: Verdict.create!(classification: "clean", confidence_score: 0.9, sources: []))

    assert_enqueued_jobs 1, only: PhishCheckJob do
      data = check_bulk(values: %w[fresh.example.com stale.example.com]).structured_content

      assert_equal %w[done running], data[:results].map { |entry| entry[:check_status] }
      assert_equal [ nil, 30 ], data[:results].map { |entry| entry[:retry_after_seconds] }
    end
  end
end
