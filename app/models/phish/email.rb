# frozen_string_literal: true

class Phish::Email < ApplicationRecord
  include Phish::Observable

  self.table_name = "phish_emails"
  set_public_id_prefix "eml"

  observes :email, check_with: :check_email

  validates :reputation_score, numericality: { greater_than_or_equal_to: 0, less_than_or_equal_to: 1 }, allow_nil: true

  normalizes :email, with: ->(email) { email.to_s.strip.downcase }

  before_validation :extract_domain, if: :email_changed?

  def self.valid_value?(value) = ValidatesEmailFormatOf.validate_email_format(value.to_s).nil?

  def self.invalid_value_message = "must be a valid email format"

  def self.attributes_from_check(results)
    details = results.map { |result| result[:details] || {} }
    first = ->(*keys) { details.lazy.flat_map { |d| keys.map { |k| d[k] } }.find { |v| !v.nil? } }

    fraud_score = first.call(:fraud_score)
    overall_score = first.call(:overall_score)

    {
      disposable: first.call(:disposable),
      free_provider: first.call(:free_provider, :free_email),
      deliverable: first.call(:deliverable),
      valid_mx: first.call(:valid_mx),
      # IPQualityScore reports fraud from 0 to 100 and EmailRep reputation from
      # 1 to 4; both become a 0 to 1 score where 1 is trustworthy.
      reputation_score: if fraud_score.present?
                          (100 - fraud_score.to_i) / 100.0
                        elsif overall_score.present?
                          overall_score.to_f / 4.0
                        end
    }.compact
  end

  private

  def extract_domain
    self.domain = email.to_s.split("@").last
  end

  def api_attributes
    {
      domain: domain,
      disposable: disposable,
      free_provider: free_provider,
      deliverable: deliverable,
      valid_mx: valid_mx,
      reputation_score: reputation_score
    }
  end
end
