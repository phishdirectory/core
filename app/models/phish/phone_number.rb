# frozen_string_literal: true

class Phish::PhoneNumber < ApplicationRecord
  include Phish::Observable

  self.table_name = "phish_phone_numbers"
  set_public_id_prefix "phn"

  E164 = /\A\+[1-9]\d{1,14}\z/
  PHONE_TYPES = %w[mobile voip landline toll_free unknown].freeze

  observes :phone_number, check_with: :check_phone

  belongs_to :carrier, class_name: "Phish::Carrier", optional: true, counter_cache: :phone_numbers_count

  validates :phone_type, inclusion: { in: PHONE_TYPES }, allow_nil: true

  normalizes :phone_number, with: ->(number) {
    Phonelib.parse(number).e164.presence || number.to_s.gsub(/[^\d+]/, "")
  }

  before_validation :extract_country_code, if: :phone_number_changed?

  def self.valid_value?(value) = value.to_s.match?(E164)

  def self.invalid_value_message = "must be in E.164 format (e.g., +14155551234)"

  def self.api_includes = [ :verdict, :carrier ]

  # IPQualityScore names line types its own way ("Wireless", "Toll Free").
  VENDOR_LINE_TYPES = {
    "wireless" => "mobile",
    "mobile" => "mobile",
    "voip" => "voip",
    "landline" => "landline",
    "toll free" => "toll_free"
  }.freeze

  def self.attributes_from_check(results)
    details = results.map { |result| result[:details] || {} }
    line_type = details.filter_map { |d| d[:line_type].presence }.first

    {
      phone_type: line_type && VENDOR_LINE_TYPES.fetch(line_type.to_s.downcase, "unknown"),
      country_code: details.filter_map { |d| d[:country].presence }.first,
      carrier_id: Phish::Carrier.find_or_create_by_name(details.filter_map { |d| d[:carrier].presence }.first)&.id
    }.compact
  end

  private

  def extract_country_code
    self.country_code ||= Phonelib.parse(phone_number).country
  end

  def api_attributes
    { phone_type: phone_type, country_code: country_code, carrier: carrier&.name }
  end
end
