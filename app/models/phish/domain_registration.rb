# frozen_string_literal: true

class Phish::DomainRegistration < ApplicationRecord
  include SoftDeletable
  include EncodedIds::UuidIdentifiable

  self.table_name = "phish_domain_registrations"
  set_public_id_prefix "dreg"

  # How long registration data stays fresh, for the WHOIS API and for the
  # lookups behind abuse reports (Report::DomainLookup).
  CACHE_TTL = 24.hours

  validates :domain, presence: true, uniqueness: { conditions: -> { kept } }
  validates :domain, format: { with: Phish::Domain::FORMAT, message: Phish::Domain.invalid_value_message }
  validates :queried_at, presence: true
  validates :source, inclusion: { in: %w[rdap whois], allow_nil: true }

  normalizes :domain, with: ->(domain) { Phish::Domain.normalize(domain) }

  def fresh?
    queried_at > CACHE_TTL.ago
  end

  def domain_age_days
    return nil unless registered_at

    ((Time.current - registered_at) / 1.day).to_i
  end

  def days_until_expiry
    return nil unless expires_at

    ((expires_at - Time.current) / 1.day).to_i
  end

  class << self
    def find_fresh(domain)
      find_by(domain: domain)&.then { |record| record.fresh? ? record : nil }
    end

    def cache_key_for(domain)
      "phish/domain_registration/#{Phish::Domain.normalize(domain)}"
    end
  end
end
