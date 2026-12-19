# frozen_string_literal: true

class Phish::Protection < ApplicationRecord
  include SoftDeletable
  include EncodedIds::UuidIdentifiable

  self.table_name = "phish_protections"
  set_public_id_prefix "prt"

  PROTECTABLE_TYPES = %w[Phish::Domain Phish::Url].freeze

  has_paper_trail

  belongs_to :protected_by, class_name: "User"

  validates :protectable_type, presence: true, inclusion: { in: PROTECTABLE_TYPES }
  validates :protectable_value, presence: true
  validates :protectable_value, uniqueness: { scope: :protectable_type, case_sensitive: false, conditions: -> { kept } }
  validate :protectable_value_is_valid

  # Stored the way the protected model stores its values, so "https://Example.com/"
  # protects the domain example.com.
  before_validation :normalize_protectable_value

  # A protection decides the verdict, so a change checks the record again now,
  # not at its next check up to 4 hours later.
  after_commit :check_protected_records, if: :changes_the_verdict?

  scope :for_domains, -> { where(protectable_type: "Phish::Domain") }
  scope :for_urls, -> { where(protectable_type: "Phish::Url") }
  scope :recent, -> { order(created_at: :desc) }
  scope :search, ->(query) { where("protectable_value ILIKE ?", "%#{sanitize_sql_like(query.to_s.strip)}%") }

  class << self
    # value is already normalized by the protected model. Older rows were
    # stored lower case, so the match ignores case.
    def protection_for(type, value)
      kept.where(protectable_type: type).find_by("LOWER(protectable_value) = ?", value.to_s.downcase)
    end
  end

  private

  def changes_the_verdict?
    previously_new_record? || saved_change_to_discarded_at? || saved_change_to_protectable_value? ||
      saved_change_to_protectable_type?
  end

  # The record this protection covers now and, after an edit, the one it
  # covered before. A value that nobody has checked has no record to change.
  # perform_later and not enqueue_once: a check that ran a moment ago
  # still holds the enqueue_once key, and this change must not wait for it.
  def check_protected_records
    targets = [ [ protectable_type, protectable_value ] ]
    targets << [ protectable_type_previously_was, protectable_value_previously_was ] if saved_change_to_protectable_value? ||
                                                                                          saved_change_to_protectable_type?
    targets.uniq.each do |type, value|
      model = type.safe_constantize if PROTECTABLE_TYPES.include?(type)
      record = model&.find_by(model.observed_attribute => value)
      PhishCheckJob.perform_later(model.kind, record.id) if record
    end
  end

  def protected_model
    protectable_type.constantize if PROTECTABLE_TYPES.include?(protectable_type)
  end

  def normalize_protectable_value
    self.protectable_value = protected_model.normalize(protectable_value) if protected_model && protectable_value.present?
  end

  def protectable_value_is_valid
    return unless protected_model && protectable_value.present?
    return if protected_model.valid_value?(protectable_value)

    errors.add(:protectable_value, protected_model.invalid_value_message)
  end
end
