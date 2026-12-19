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

  # How old a verdict may be before a lookup of the record checks it again.
  RECHECK_AFTER = 4.hours

  # A late answer only counts when it found something out. "unknown" or
  # "pending" there means it learned nothing.
  ANSWER_VERDICTS = %w[phishing suspicious clean].freeze

  # How much a classification says is wrong with a record. A late scan may
  # not move a verdict down this order.
  SEVERITY = { "unknown" => 0, "clean" => 1, "suspicious" => 2, "phishing" => 3 }.freeze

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

    scope :seen_recently, ->(threshold = 7.days) { where("last_seen_at > ?", threshold.ago) }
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

    # Records that someone asked about value, which must be valid, and queues
    # a check when its verdict is stale.
    def observe(value)
      find_or_create_for(value).tap do |record|
        record.touch_last_seen!
        record.enqueue_check if record.stale?
      end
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

  # The value the vendors are asked about. A kind can ask about something
  # other than what it stores, as a shortened URL asks about its destination.
  def checked_value = observed_value

  def checked? = last_checked_at.present?

  def stale? = last_checked_at.nil? || last_checked_at < RECHECK_AFTER.ago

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
  # A protected record asks no vendor. The protection can be of the record's
  # own value or of the value the vendors are asked about, as for a
  # shortened URL and its destination.
  def check!(aggregator: Phish::AggregatorService.new)
    protection = current_protection
    result = if protection
      aggregator.protected_outcome(self.class, observed_value, protection)
    else
      aggregator.check(self.class, checked_value)
    end
    apply_check!(result, aggregator: aggregator)
  end

  def current_protection
    protection || (self.class.protection_for(checked_value) if checked_value != observed_value)
  end

  # Checks now when the verdict is stale. Returns false when that check
  # reached no vendor at all, which is an outage and not a finding.
  def refresh!
    return true unless stale?

    !check!.dig(:details, :all_services_failed)
  end

  # Scores one vendor's late answer together with the answers stored from the
  # last check. Without an answer it asks the vendor again, after a rate
  # limit. With one, it takes a scan the vendor finished after the check.
  #
  # A late answer writes only when it adds something: not when it is unknown
  # or pending, not when the verdict already holds it, and not for a record
  # that a trusted source set or that is protected. A late scan also may not
  # lower the verdict: a scanner that saw nothing does not undo a detection.
  # Returns the outcome written, or nil.
  #
  # The vendor is asked outside the lock. Reading, scoring and writing happen
  # inside it, so two late answers cannot erase each other.
  def recheck!(service_name, answer: nil, aggregator: Phish::AggregatorService.new)
    return if verdict&.trusted_source

    late_scan = !answer.nil?
    if current_protection
      return if late_scan

      return rescore!(service_name, nil, late_scan: false, aggregator: aggregator)
    end

    answer ||= aggregator.ask(self.class, checked_value, service_name)
    return unless answer

    unless ANSWER_VERDICTS.include?(answer[:verdict])
      schedule_scan_collections(pending_scans_in(answer)) unless late_scan
      return
    end

    rescore!(service_name, answer, late_scan: late_scan, aggregator: aggregator)
  end

  # Stores the outcome of a check as this record's verdict.
  #
  # An "unknown" result means we learned nothing this time, which is very
  # different from learning that a record is clean. Every vendor failing at once
  # produces "unknown", so writing it over an existing verdict would let an
  # outage quietly downgrade a confirmed phishing record. The verdict we have
  # stays; only the attempt is logged.
  def record_check!(result)
    # A protected verdict is not knowledge from a source: once the protection
    # is gone, a check that learns nothing replaces it.
    if result[:verdict] == "unknown" && Verdict::KNOWN.include?(verdict&.classification) &&
       (verdict.classification != "protected" || current_protection.present?)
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

  # A protection can change while the vendors answer. The protection as it is
  # now decides: a protected record gets the protected outcome, and a
  # protected outcome for a record that is no longer protected writes
  # nothing, because the check that the removal queued writes the verdict.
  def apply_check!(result, aggregator: Phish::AggregatorService.new)
    protection = current_protection
    if protection && result[:verdict] != "protected"
      result = aggregator.protected_outcome(self.class, observed_value, protection)
    elsif protection.nil? && result[:verdict] == "protected"
      return result
    end

    record_check!(result)
    after_check(result)
    result
  end

  def after_check(result)
    count_check(result)
    schedule_retries(result.dig(:details, :rate_limited_services) || [])
    schedule_scan_collections(result.dig(:details, :pending_scans) || [])
    after_phishing_verdict if result[:verdict] == "phishing"
  end

  def count_check(result)
    StatsD.increment("phish.checks", tags: { type: self.class.kind.to_s, verdict: result[:verdict].to_s, cached: "false" })
  end

  # A late answer tells anyone only when it turned the record into phishing.
  # The check that made it phishing already did.
  def rescore!(service_name, answer, late_scan:, aggregator:)
    outcome, before = with_lock { rescore_locked(service_name, answer, late_scan: late_scan, aggregator: aggregator) }
    return unless outcome

    count_check(outcome)
    after_phishing_verdict if outcome[:verdict] == "phishing" && before != "phishing"
    outcome
  end

  # Runs inside the row lock, which reloaded the record and its verdict.
  # Returns the outcome and the classification before it, or nil when
  # nothing was written.
  def rescore_locked(service_name, answer, late_scan:, aggregator:)
    return if verdict&.trusted_source

    previous_results = verdict&.source_entries&.map(&:to_h) || []
    return if answer && already_recorded?(previous_results, answer)

    before = verdict&.classification
    # The protection as it is now decides, as in apply_check!.
    protection = current_protection
    outcome = if protection
      aggregator.protected_outcome(self.class, observed_value, protection)
    else
      aggregator.recheck(self.class, checked_value, service_name, previous_results: previous_results, answer: answer)
    end
    return unless outcome
    return if protection.nil? && outcome[:verdict] == "protected"
    return if late_scan && SEVERITY.fetch(outcome[:verdict], 0) < SEVERITY.fetch(before, 0)

    record_check!(outcome)
    [ outcome, before ]
  end

  def pending_scans_in(answer)
    details = answer[:details] || {}
    return [] unless details[:status] == "pending" && details[:scan_id].present?

    [ { service: answer[:service], scan_id: details[:scan_id] } ]
  end

  def already_recorded?(previous_results, answer)
    previous_results.any? do |previous|
      previous[:service].to_s == answer[:service].to_s &&
        previous[:verdict].to_s == answer[:verdict].to_s &&
        previous[:confidence].to_f == answer[:confidence].to_f
    end
  end

  # One retry per record and vendor, and only for a vendor that can answer
  # within PhishServiceRetryJob::MAX_WAIT. A vendor whose daily quota ran out says "retry after
  # a day": the next check of the stale verdict asks it again anyway, and a day
  # of queued retries would all run when the quota comes back and spend it at
  # once. On 2026-12-19 each check queued about 12 retries this way.
  def schedule_retries(rate_limited)
    rate_limited.each do |info|
      wait = HttpClient.retry_wait(info[:retry_after])
      next if wait > PhishServiceRetryJob::MAX_WAIT

      # The retries run at low priority and can wait in a backlog for hours,
      # so the marker lasts until the verdict is stale again, and the job
      # removes it when it starts.
      PhishServiceRetryJob.enqueue_once(
        record_type: self.class.kind, record_id: id, service_name: info[:service],
        key: PhishServiceRetryJob.once_key(self.class.kind, id, info[:service]),
        window: wait + RECHECK_AFTER, wait: wait
      )
    end
  end

  def schedule_scan_collections(pending_scans)
    pending_scans.each do |scan|
      PhishScanCollectJob
        .set(wait: PhishScanCollectJob::COLLECT_AFTER)
        .perform_later(
          record_type: self.class.kind, record_id: id, service_name: scan[:service], scan_id: scan[:scan_id],
          checked_at: Time.current
        )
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
