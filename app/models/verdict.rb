# frozen_string_literal: true

class Verdict < ApplicationRecord
  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "vrd"

  CLASSIFICATIONS = %w[phishing suspicious clean unknown protected].freeze

  # A score from HIGH_CONFIDENCE up is trusted enough to report; one under
  # MEDIUM_CONFIDENCE is a guess.
  HIGH_CONFIDENCE = 0.8
  MEDIUM_CONFIDENCE = 0.5

  SourceEntry = Data.define(:service, :verdict, :confidence, :checked_at)

  has_many :phish_domains, class_name: "Phish::Domain", dependent: :nullify
  has_many :phish_urls, class_name: "Phish::Url", dependent: :nullify
  has_many :phish_phone_numbers, class_name: "Phish::PhoneNumber", dependent: :nullify
  has_many :phish_emails, class_name: "Phish::Email", dependent: :nullify

  validates :classification, presence: true, inclusion: { in: CLASSIFICATIONS }
  validates :confidence_score, numericality: { greater_than_or_equal_to: 0, less_than_or_equal_to: 1 }, allow_nil: true

  scope :phishing, -> { where(classification: "phishing") }
  scope :suspicious, -> { where(classification: "suspicious") }
  scope :clean, -> { where(classification: "clean") }
  scope :unknown, -> { where(classification: "unknown") }
  scope :protected_classification, -> { where(classification: "protected") }
  scope :high_confidence, -> { where(confidence_score: HIGH_CONFIDENCE..) }
  scope :low_confidence, -> { where(confidence_score: ...MEDIUM_CONFIDENCE) }
  scope :dangerous, -> { phishing.or(suspicious) }

  def phishing? = classification == "phishing"

  def suspicious? = classification == "suspicious"

  def clean? = classification == "clean"

  def unknown? = classification == "unknown"

  def protected_classification? = classification == "protected"

  def dangerous? = phishing? || suspicious?

  def safe? = clean? || protected_classification?

  def sources_list = sources || []

  # One entry per source that weighed in. Older rows stored a trusted source as
  # name/result rather than service/verdict, so both spellings are read.
  def source_entries
    sources_list.map do |source|
      source = source.to_h.stringify_keys
      SourceEntry.new(
        service: source["service"] || source["name"] || source["service_name"],
        verdict: source["verdict"] || source["result"],
        confidence: source["confidence"],
        checked_at: source["checked_at"]
      )
    end
  end

  def metadata_hash = metadata || {}
end
