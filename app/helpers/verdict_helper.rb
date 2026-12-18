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

  CONFIDENCE_BAR_CLASSES = { success: "bg-success", warning: "bg-warning", danger: "bg-danger" }.freeze

  # One entry of Verdict#sources_list, which has held two shapes over time:
  # { name:, result: } and { service:, verdict: }, with string or symbol keys.
  VerdictSource = Struct.new(:name, :result, :result_class, :confidence, :checked_at)

  SOURCE_RESULT_CLASSES = { "clean" => "text-success", "phishing" => "text-danger" }.freeze

  def verdict_tone(classification)
    VERDICT_TONES.fetch(classification.to_s, :neutral)
  end

  def verdict_label(classification)
    VERDICT_LABELS.fetch(classification.to_s, VERDICT_LABELS["unknown"])
  end

  def verdict_badge(classification, size: :sm)
    render "shared/badge", label: verdict_label(classification), tone: verdict_tone(classification), size: size
  end

  # Green from 0.8, amber from 0.5.
  def confidence_tone(score)
    if score >= 0.8 then :success
    elsif score >= 0.5 then :warning
    else :danger
    end
  end

  def confidence_bar_class(score)
    CONFIDENCE_BAR_CLASSES.fetch(confidence_tone(score))
  end

  def verdict_source(source)
    source = source.with_indifferent_access
    result = (source[:result] || source[:verdict])&.to_s
    checked_at = source[:checked_at]

    VerdictSource.new(
      (source[:name] || source[:service])&.to_s&.titleize || "Unknown Source",
      result&.titleize || "—",
      SOURCE_RESULT_CLASSES.fetch(result, "text-surface-600"),
      source[:confidence],
      checked_at && Time.zone.parse(checked_at.to_s)
    )
  end

  def last_checked_text(record)
    record.last_checked_at ? "#{time_ago_in_words(record.last_checked_at)} ago" : "Never"
  end
end
