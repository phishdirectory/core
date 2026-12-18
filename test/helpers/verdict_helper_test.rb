# frozen_string_literal: true

require "test_helper"

class VerdictHelperTest < ActionView::TestCase
  test "tones and labels cover exactly the verdict classifications" do
    assert_equal Verdict::CLASSIFICATIONS.sort, VerdictHelper::VERDICT_TONES.keys.sort
    assert_equal Verdict::CLASSIFICATIONS.sort, VerdictHelper::VERDICT_LABELS.keys.sort
  end

  test "an unrecognised classification is shown as unknown" do
    assert_equal "Unknown", verdict_label("whatever")
    assert_equal :neutral, verdict_tone(nil)
  end

  test "every tone used for a verdict has CSS classes" do
    VerdictHelper::VERDICT_TONES.each_value do |tone|
      assert ApplicationHelper::TONE_CLASSES.key?(tone), "#{tone} has no classes"
    end
  end

  test "confidence tone changes at 0.5 and 0.8" do
    assert_equal :danger, confidence_tone(0.49)
    assert_equal :warning, confidence_tone(0.5)
    assert_equal :warning, confidence_tone(0.79)
    assert_equal :success, confidence_tone(0.8)
  end

  test "reputation has its own bands" do
    assert_equal :danger, reputation_tone(0.39)
    assert_equal :warning, reputation_tone(0.4)
    assert_equal :success, reputation_tone(0.7)
  end

  test "the confidence scopes use the same bands as the tone" do
    high = Verdict.create!(classification: "phishing", confidence_score: Verdict::HIGH_CONFIDENCE)
    low = Verdict.create!(classification: "phishing", confidence_score: Verdict::MEDIUM_CONFIDENCE - 0.01)

    assert_includes Verdict.high_confidence, high
    assert_not_includes Verdict.low_confidence, high
    assert_includes Verdict.low_confidence, low
  end

  test "account status tones cover the User and Service states" do
    states = User.aasm.states.map { |state| state.name.to_s } + Service.aasm.states.map { |state| state.name.to_s }

    assert_empty states - ApplicationHelper::ACCOUNT_STATUS_TONES.keys
  end

  def entry(source)
    Verdict.new(sources: [ source ]).source_entries.first
  end

  test "a source in the old shape reads like one in the new shape" do
    old = verdict_source(entry("name" => "google_safe_browsing", "result" => "phishing"))
    current = verdict_source(entry("service" => "google_safe_browsing", "verdict" => "phishing", "checked_at" => 1.hour.ago.iso8601))

    assert_equal "Google Safe Browsing", old.name
    assert_equal old.name, current.name
    assert_equal VerdictHelper::SOURCE_RESULT_CLASSES["phishing"], old.result_class
    assert_equal "Phishing", current.result
  end

  test "a source with nothing in it has a placeholder name and result" do
    source = verdict_source(entry({}))

    assert_equal "Unknown Source", source.name
    assert_equal "—", source.result
    assert_nil source.checked_at
  end
end
