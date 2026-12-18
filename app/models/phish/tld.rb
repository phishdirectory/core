# frozen_string_literal: true

class Phish::Tld < ApplicationRecord
  include SoftDeletable
  include EncodedIds::UuidIdentifiable

  self.table_name = "phish_tlds"
  set_public_id_prefix "tld"

  has_many :domains, class_name: "Phish::Domain", foreign_key: :tld_id, dependent: :nullify

  validates :name, presence: true, uniqueness: { conditions: -> { kept } }
  validates :name, format: {
    with: /\A[a-z0-9]+([\-\.][a-z0-9]+)*\z/,
    message: "must be a valid TLD format (lowercase)"
  }

  normalizes :name, with: ->(name) { name.strip.downcase }

  scope :cleandns_supported, -> { where(cleandns_supported: true) }

  class << self
    # Extract TLD from a domain string using PublicSuffix
    # Handles compound TLDs like .co.uk, .com.au correctly
    def extract_from_domain(domain_string)
      return nil if domain_string.blank?

      normalized = domain_string.to_s.strip.downcase

      begin
        parsed = PublicSuffix.parse(normalized)
        parsed.tld
      rescue PublicSuffix::DomainNotAllowed, PublicSuffix::DomainInvalid
        # Fallback to naive extraction for invalid/unknown TLDs
        parts = normalized.split(".")
        parts.length > 1 ? parts.last : nil
      end
    end

    # Find or create TLD record from domain string
    # Uses upsert to handle race conditions atomically
    def find_or_create_from_domain(domain_string)
      tld_name = extract_from_domain(domain_string)
      return nil if tld_name.blank?

      # Use upsert for atomic find-or-create that handles race conditions
      result = upsert(
        { name: tld_name },
        unique_by: :name,
        returning: [ :id ]
      )

      find(result.rows.first.first)
    end
  end

  def update_from_cleandns!(registrars_list: [], resellers_list: [], supported: true)
    update!(
      cleandns_supported: supported,
      registrars: registrars_list,
      resellers: resellers_list,
      cleandns_synced_at: Time.current
    )
  end
end
