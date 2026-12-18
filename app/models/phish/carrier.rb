# frozen_string_literal: true

class Phish::Carrier < ApplicationRecord
  include SoftDeletable
  include EncodedIds::UuidIdentifiable

  self.table_name = "phish_carriers"
  set_public_id_prefix "car"

  has_many :phone_numbers, class_name: "Phish::PhoneNumber", foreign_key: :carrier_id, dependent: :nullify

  validates :name, presence: true, uniqueness: { conditions: -> { kept } }

  CARRIER_TYPES = %w[mobile voip landline toll_free unknown].freeze
  validates :carrier_type, inclusion: { in: CARRIER_TYPES }, allow_nil: true

  normalizes :name, with: ->(name) { name.strip }

  class << self
    # An upsert, so two checks naming a new carrier at once both get the one row.
    def find_or_create_by_name(carrier_name)
      return nil if carrier_name.blank?

      result = upsert(
        { name: carrier_name.strip },
        unique_by: :name,
        returning: [ :id ]
      )

      find(result.rows.first.first)
    end
  end
end
