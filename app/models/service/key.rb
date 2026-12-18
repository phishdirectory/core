# frozen_string_literal: true

class Service::Key < ApplicationRecord
  self.table_name = "service_keys"

  include AASM
  include SoftDeletable
  include EncodedIds::UuidIdentifiable
  include DigestedKey

  set_public_id_prefix "sak"

  has_paper_trail

  belongs_to :service, counter_cache: :keys_count
  # Nothing writes usages any more. The association stays so deleting a key
  # also deletes its old rows, which a foreign key still points at.
  has_many :usages, class_name: "Service::KeyUsage", foreign_key: :key_id, dependent: :delete_all
  has_many :api_requests, as: :authenticatable, dependent: :destroy

  scope :trusted_sources, -> { where(trusted_source: true) }

  # Service keys have no prefix: that is what tells them apart from user keys
  # (UserApiKey::KEY_PREFIX).
  KEY_BYTES = 24
  PLAINTEXT_PATTERN = /\b\h{#{KEY_BYTES * 2}}\b/

  before_validation :generate_credentials, on: :create

  # State machine for key status (uses PostgreSQL enum, not Rails enum)
  aasm column: :status do
    state :active, initial: true
    state :deprecated
    state :revoked

    event :deprecate do
      transitions from: :active, to: :deprecated
    end

    event :revoke do
      transitions from: %i[active deprecated], to: :revoked
    end

    event :reactivate do
      transitions from: :deprecated, to: :active
    end
  end

  def usable?
    active? && service.operational?
  end

  # True when this key may push its own verdicts into the database through
  # Api::V1::Source::EntriesController. Trust alone is not enough: a revoked
  # key, or one belonging to a suspended service, writes nothing.
  def trusted_source_writer?
    trusted_source? && usable?
  end

  def mark_trusted_source!
    update!(trusted_source: true)
  end

  def unmark_trusted_source!
    update!(trusted_source: false)
  end

  private

  def generate_credentials
    assign_new_key(SecureRandom.hex(KEY_BYTES))
    self.key_hint ||= plaintext_key&.last(4)
  end
end
