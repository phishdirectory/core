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
