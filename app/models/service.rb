# frozen_string_literal: true

class Service < ApplicationRecord
  include AASM
  include SoftDeletable
  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "svc"

  has_paper_trail

  has_many :service_keys, class_name: "Service::Key", dependent: :destroy
  has_many :service_webhooks, class_name: "Service::Webhook", dependent: :destroy

  validates :name, presence: true, uniqueness: { conditions: -> { kept } }

  before_destroy :require_decommissioned

  # State machine for service status (uses PostgreSQL enum, not Rails enum)
  aasm column: :status do
    state :active, initial: true
    state :suspended
    state :decommissioned

    event :suspend do
      transitions from: :active, to: :suspended
    end

    event :reactivate do
      transitions from: :suspended, to: :active
    end

    event :decommission do
      transitions from: %i[active suspended], to: :decommissioned
      after do
        service_keys.each(&:revoke!)
      end
    end
  end

  def operational?
    active?
  end

  def generate_key!(notes: nil, trusted_source: false)
    service_keys.create!(notes: notes, trusted_source: trusted_source)
  end

  def active_keys
    service_keys.active
  end

  # Keys this service may use to push its own verdicts to us. Only usable keys
  # count, so a suspended service has none even while its keys stay flagged.
  def trusted_source_keys
    service_keys.trusted_sources.active
  end

  def trusted_source?
    operational? && trusted_source_keys.exists?
  end

  def register_webhook!(url:)
    service_webhooks.create!(url: url)
  end

  private

  def require_decommissioned
    return if decommissioned?

    errors.add(:base, "Service must be decommissioned before deletion")
    throw(:abort)
  end
end
