# frozen_string_literal: true

# How a verdict looks. Every page that shows a classification or a confidence
# score goes through here, so the same verdict is never coloured or worded two
# ways.
module VerdictHelper
  # Keys of both maps are Verdict::CLASSIFICATIONS.
  VERDICT_TONES = {
    "phishing" => :danger,
    "suspicious" => :warning,
    "clean" => :success,
    "protected" => :info,
    "unknown" => :neutral
  }.freeze

  VERDICT_LABELS = {
    "phishing" => "Phishing",
    "suspicious" => "Suspicious",
    "clean" => "Clean",
    "protected" => "Protected",
    "unknown" => "Unknown"
  }.freeze

  CONFIDENCE_BAR_CLASSES = { success: "bg-ink", warning: "bg-ink", danger: "bg-ribbon" }.freeze

  # How one Verdict::SourceEntry is displayed.
  VerdictSource = Struct.new(:name, :result, :result_class, :confidence, :checked_at)

  SOURCE_RESULT_CLASSES = { "clean" => "text-ink", "phishing" => "text-ribbon font-medium" }.freeze

  def verdict_tone(classification)
    VERDICT_TONES.fetch(classification.to_s, :neutral)
  end

  def verdict_label(classification)
    VERDICT_LABELS.fetch(classification.to_s, VERDICT_LABELS["unknown"])
  end

  def verdict_badge(classification, size: :sm)
    render "shared/badge", label: verdict_label(classification), tone: verdict_tone(classification), size: size
  end

  # An email address's reputation is a different score from a verdict's
  # confidence, with its own bands.
  GOOD_REPUTATION = 0.7
  FAIR_REPUTATION = 0.4

  def confidence_tone(score)
    score_tone(score, Verdict::HIGH_CONFIDENCE, Verdict::MEDIUM_CONFIDENCE)
  end

  def reputation_tone(score)
    score_tone(score, GOOD_REPUTATION, FAIR_REPUTATION)
  end

  def confidence_bar_class(score)
    CONFIDENCE_BAR_CLASSES.fetch(confidence_tone(score))
  end

  def reputation_bar_class(score)
    CONFIDENCE_BAR_CLASSES.fetch(reputation_tone(score))
  end

  def verdict_source(entry)
    result = entry.verdict&.to_s

    VerdictSource.new(
      entry.service.present? ? Phish::ServiceFactory.display_name(entry.service) : "Unknown Source",
      result&.titleize || "—",
      SOURCE_RESULT_CLASSES.fetch(result, "text-secondary"),
      entry.confidence,
      entry.checked_at && Time.zone.parse(entry.checked_at.to_s)
    )
  end

  def last_checked_text(record)
    record.last_checked_at ? "#{time_ago_in_words(record.last_checked_at)} ago" : "Never"
  end

  private

  def score_tone(score, good, fair)
    if score >= good then :success
    elsif score >= fair then :warning
    else :danger
    end
  end
end
