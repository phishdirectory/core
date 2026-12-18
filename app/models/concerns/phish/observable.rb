# frozen_string_literal: true

# Something people ask us about: a domain, a URL, an email address or a phone
# number. Every kind is normalized, validated, checked by the vendors, scored and
# stored with one Verdict the same way, so all of that lives here and each model
# only declares what is particular to its kind.
#
#   class Phish::Domain < ApplicationRecord
#     include Phish::Observable
#     observes :domain, check_with: :check_domain
#   end
module Phish::Observable
  extend ActiveSupport::Concern

  # How stale a verdict may be before somebody asking about the record right
  # now triggers a fresh check.
  ACTIVE_QUERY_THRESHOLD = 4.hours

  # How stale a verdict may be before the background sweep checks it again.
  STALE_AFTER = 24.hours

  # Classifications that represent real knowledge about a record. A check that
  # learned nothing ("unknown") never replaces one of these.
  MEANINGFUL_CLASSIFICATIONS = %w[phishing suspicious clean protected].freeze

  # Every kind, keyed by the name the API, the jobs and the dashboard use for it.
  def self.kinds
    {
      "domain" => Phish::Domain,
      "url" => Phish::Url,
      "email" => Phish::Email,
      "phone_number" => Phish::PhoneNumber
    }
  end

  def self.kind(name)
    kinds.fetch(name.to_s) { raise ArgumentError, "Unknown kind: #{name}" }
  end

  included do
    include SoftDeletable
    include EncodedIds::UuidIdentifiable
    include Classifiable

    belongs_to :verdict, optional: true

    class_attribute :observed_attribute, instance_writer: false
    class_attribute :vendor_check_method, instance_writer: false

    scope :checked, -> { where.not(last_checked_at: nil) }
    scope :unchecked, -> { where(last_checked_at: nil) }
    scope :stale, ->(threshold = STALE_AFTER) { where(last_checked_at: ...threshold.ago) }
    scope :needs_check, -> { unchecked.or(stale) }
    scope :with_verdict, -> { where.not(verdict_id: nil) }
    scope :seen_recently, ->(threshold = 7.days) { where("last_seen_at > ?", threshold.ago) }
    scope :not_seen_recently, ->(threshold = 7.days) { where("last_seen_at IS NULL OR last_seen_at <= ?", threshold.ago) }
    scope :classified_as, ->(classification) { joins(:verdict).where(verdicts: { classification: classification }) }
    scope :phishing, -> { classified_as("phishing") }
    scope :suspicious, -> { classified_as("suspicious") }
    scope :clean, -> { classified_as("clean") }

    delegate :classification, :confidence_score, :phishing?, :suspicious?, :clean?, :dangerous?, :safe?,
             to: :verdict, allow_nil: true
  end

  class_methods do
    # Declares the column holding the value and the vendor method that checks it.
    def observes(attribute, check_with:)
      self.observed_attribute = attribute
      self.vendor_check_method = check_with

      validates attribute, presence: true, uniqueness: { conditions: -> { kept } }
      validate :observed_value_is_valid
    end

    def kind = model_name.element

    def normalize(value) = normalize_value_for(observed_attribute, value.to_s)

    # Subclasses say what a well formed, already normalized value looks like.
    def valid_value?(_value) = raise(NotImplementedError)

    def invalid_value_message = "must be a valid #{kind.humanize(capitalize: false)}"

    def find_or_create_for(value)
      find_or_create_by_natural_key!(observed_attribute => normalize(value))
    end

    def protection_for(value)
      Phish::Protection.protection_for(name, normalize(value))
    end

    # What #as_api_json reads, for loading many records at once.
    def api_includes = [ :verdict ]

    # The attributes a kind takes from a check, besides its verdict: email
    # deliverability, phone line type and so on. Most kinds take none.
    def attributes_from_check(_results) = {}
  end

  def observed_value = self[observed_attribute]

  def checked? = last_checked_at.present?

  def stale?(threshold = STALE_AFTER) = last_checked_at.nil? || last_checked_at < threshold.ago

  def needs_check?(threshold = STALE_AFTER) = stale?(threshold)

  def protection = self.class.protection_for(observed_value)

  def protected? = protection.present?

  def touch_last_seen!
    update!(last_seen_at: Time.current)
  end

  # Queues a check unless one was queued for this record in the last few minutes.
  def enqueue_check
    PhishCheckJob.enqueue_once(self.class.kind, id, key: "#{self.class.kind}:#{id}")
  end

  # Runs every vendor for this kind and records the outcome.
  def check!(aggregator: Phish::AggregatorService.new)
    apply_check!(aggregator.check(self.class, observed_value))
  end

  # Asks one vendor again after it was rate limited during a check. Returns
  # nil when the vendor still has nothing to say.
  def recheck!(service_name, aggregator: Phish::AggregatorService.new)
    previous_results = verdict&.source_entries&.map(&:to_h) || []
    result = aggregator.recheck(self.class, observed_value, service_name, previous_results: previous_results)
    apply_check!(result) if result
  end

  # Stores the outcome of a check as this record's verdict.
  #
  # An "unknown" result means we learned nothing this time, which is very
  # different from learning that a record is clean. Every vendor failing at once
  # produces "unknown", so writing it over an existing verdict would let an
  # outage quietly downgrade a confirmed phishing record. The verdict we have
  # stays; only the attempt is logged.
  def record_check!(result)
    if result[:verdict] == "unknown" && MEANINGFUL_CLASSIFICATIONS.include?(verdict&.classification)
      Rails.logger.warn(
        "[#{self.class.name}] Keeping #{verdict.classification} verdict for #{id}: this check returned " \
        "unknown (#{result.dig(:details, :reason) || "no reason given"})"
      )
      return verdict
    end

    write_verdict!(
      classification: result[:verdict],
      confidence: result[:confidence],
      sources: result.dig(:details, :service_results) || [],
      metadata: result[:details] || {},
      attributes: result.dig(:details, :attributes) || {}
    )
  end

  # Records a verdict a trusted source supplied. The source is the only source
  # and its classification stands. A trusted source may not send "unknown", so
  # it can never overwrite knowledge with the absence of it.
  def record_trusted_verdict!(classification:, confidence:, source:, metadata: {})
    submitted_at = Time.current.iso8601

    write_verdict!(
      classification: classification,
      confidence: confidence,
      sources: [ { "service" => source, "verdict" => classification, "confidence" => confidence, "checked_at" => submitted_at } ],
      metadata: metadata.merge("trusted_source" => source, "submitted_at" => submitted_at, "reason" => "Trusted source submission")
    )
  end

  # Called after a check that ended in a phishing verdict. Kinds that tell
  # anyone about it (webhooks, abuse reports) override this.
  def after_phishing_verdict; end

  def as_api_json
    {
      id: public_id,
      observed_attribute => observed_value,
      **api_attributes,
      verdict: classification || "unknown",
      confidence: confidence_score,
      scam_category: scam_category,
      scam_subcategory: scam_subcategory,
      verdict_id: verdict&.public_id,
      last_checked: last_checked_at&.iso8601,
      created_at: created_at.iso8601
    }
  end

  private

  # Extra fields a kind adds to its API representation.
  def api_attributes = {}

  def apply_check!(result)
    record_check!(result)
    ApiMetricsService.record_phish_check(type: self.class.kind, verdict: result[:verdict], cached: false)
    schedule_retries(result.dig(:details, :rate_limited_services) || [])
    after_phishing_verdict if result[:verdict] == "phishing"
    result
  end

  def schedule_retries(rate_limited)
    rate_limited.each do |info|
      PhishServiceRetryJob
        .set(wait: [ (info[:retry_after] || 60).to_i, 5 ].max.seconds)
        .perform_later(record_type: self.class.kind, record_id: id, service_name: info[:service])
    end
  end

  def write_verdict!(classification:, confidence:, sources:, metadata:, attributes: {})
    transaction do
      record_verdict = verdict || build_verdict
      record_verdict.update!(
        classification: classification,
        confidence_score: confidence,
        sources: sources,
        metadata: metadata
      )
      update!(verdict: record_verdict, last_checked_at: Time.current, **attributes)
      record_verdict
    end
  end

  def observed_value_is_valid
    value = observed_value
    return if value.blank? || self.class.valid_value?(value)

    errors.add(observed_attribute, self.class.invalid_value_message)
  end
end
