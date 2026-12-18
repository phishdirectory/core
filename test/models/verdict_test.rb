# frozen_string_literal: true

require "test_helper"

class VerdictTest < ActiveSupport::TestCase
  test "a retried vendor answer stored whole under result reads its verdict and confidence" do
    verdict = Verdict.new(sources: [ {
      "name" => "virustotal",
      "result" => { "service" => "virustotal", "verdict" => "phishing", "confidence" => 0.8, "details" => { "malicious" => 12 } },
      "checked_at" => "2025-06-01T12:00:00Z"
    } ])

    entry = verdict.source_entries.first

    assert_equal "virustotal", entry.service
    assert_equal "phishing", entry.verdict
    assert_equal 0.8, entry.confidence
    assert_equal "2025-06-01T12:00:00Z", entry.checked_at
  end

  test "a trusted source stored as name and result reads as before" do
    entry = Verdict.new(sources: [ { "name" => "fish_fish", "result" => "phishing" } ]).source_entries.first

    assert_equal "fish_fish", entry.service
    assert_equal "phishing", entry.verdict
    assert_nil entry.confidence
  end
end
