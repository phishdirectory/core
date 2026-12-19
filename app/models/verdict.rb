# frozen_string_literal: true

class Verdict < ApplicationRecord
  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "vrd"

  # The value is, or may be, malicious.
  THREATS = %w[phishing suspicious].freeze
  # What a check can conclude about the value itself.
  JUDGEMENTS = (THREATS + %w[clean]).freeze
  CLASSIFICATIONS = (JUDGEMENTS + %w[unknown protected]).freeze
  # Real knowledge about a record: everything but "unknown".
  KNOWN = (CLASSIFICATIONS - %w[unknown]).freeze

  # A score from HIGH_CONFIDENCE up is trusted enough to report; one under
  # MEDIUM_CONFIDENCE is a guess.
  HIGH_CONFIDENCE = 0.8
  MEDIUM_CONFIDENCE = 0.5

  # reference, url and link_kind are the evidence link, see Phish::EvidenceLink.
  SourceEntry = Data.define(:service, :verdict, :confidence, :checked_at, :reference, :url, :link_kind, :matched_indicators)

  has_many :phish_domains, class_name: "Phish::Domain", dependent: :nullify
  has_many :phish_urls, class_name: "Phish::Url", dependent: :nullify
  has_many :phish_phone_numbers, class_name: "Phish::PhoneNumber", dependent: :nullify
  has_many :phish_emails, class_name: "Phish::Email", dependent: :nullify

  validates :classification, presence: true, inclusion: { in: CLASSIFICATIONS }
  validates :confidence_score, numericality: { greater_than_or_equal_to: 0, less_than_or_equal_to: 1 }, allow_nil: true

  scope :high_confidence, -> { where(confidence_score: HIGH_CONFIDENCE..) }
  scope :low_confidence, -> { where(confidence_score: ...MEDIUM_CONFIDENCE) }

  def phishing? = classification == "phishing"

  def suspicious? = classification == "suspicious"

  def clean? = classification == "clean"

  def protected_classification? = classification == "protected"

  def dangerous? = THREATS.include?(classification)

  def safe? = clean? || protected_classification?

  def sources_list = sources || []

  # One entry per source that weighed in. Older rows stored a trusted source as
  # name/result rather than service/verdict, so both spellings are read. A
  # retried vendor was stored as name/result too, with result holding the
  # vendor's whole answer, so its verdict and confidence are read from inside.
  def source_entries
    sources_list.map do |source|
      source = source.to_h.stringify_keys
      result = source["result"]
      answer = result.is_a?(Hash) ? result.stringify_keys : { "verdict" => result }

      SourceEntry.new(
        service: source["service"] || source["name"] || source["service_name"] || answer["service"],
        verdict: source["verdict"] || answer["verdict"],
        confidence: source["confidence"] || answer["confidence"],
        checked_at: source["checked_at"],
        reference: source["reference"],
        url: source["url"],
        link_kind: source["link_kind"],
        matched_indicators: source["matched_indicators"]
      )
    end
  end

  def metadata_hash = metadata || {}

  # The trusted source that set this verdict, or nil when a check set it.
  def trusted_source = metadata_hash["trusted_source"].presence
end
