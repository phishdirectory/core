# frozen_string_literal: true

class Phish::Domain < ApplicationRecord
  include Phish::Observable

  self.table_name = "phish_domains"
  set_public_id_prefix "dom"

  FORMAT = /\A[a-z0-9]+([\-.][a-z0-9]+)*\.[a-z]{2,}\z/i

  observes :domain, check_with: :check_domain

  belongs_to :tld, class_name: "Phish::Tld", optional: true, counter_cache: :domains_count

  # People paste links where we want a host, so everything around the host
  # (scheme, credentials, path, query, fragment and port) is dropped.
  normalizes :domain, with: ->(value) {
    value.to_s.strip.downcase
         .sub(%r{\A[a-z][a-z0-9+.\-]*://}, "")
         .split(%r{[/?#]}, 2).first.to_s
         .split("@").last.to_s
         .split(":").first.to_s
         .chomp(".")
  }

  before_validation :associate_tld, if: :domain_changed?

  scope :needs_availability_check, ->(threshold = 1.hour) {
    where("availability_checked_at IS NULL OR availability_checked_at < ?", threshold.ago)
  }
  scope :without_tld, -> { where(tld_id: nil) }

  def self.valid_value?(value) = value.to_s.match?(FORMAT)

  def self.invalid_value_message = "must be a valid domain format"

  def update_availability!(dns_resolvable:, http_reachable:)
    update!(
      dns_resolvable: dns_resolvable,
      http_reachable: http_reachable,
      availability_checked_at: Time.current
    )
  end

  # Whether the site was up at its last availability check: the domain
  # resolved and its site answered. nil until it has been checked. A site
  # that is down keeps its verdict: down is not clean, and it can come back.
  def active
    return if availability_checked_at.nil?

    dns_resolvable == true && http_reachable == true
  end

  def after_phishing_verdict
    WebhookService.notify_domain_verdict(self, verdict)
    Report::CreateCaseJob.perform_later(self.class.name, id) if Flipper.enabled?(:auto_reporting)
  end

  private

  def api_attributes
    { active: active, active_checked_at: availability_checked_at&.iso8601 }
  end

  def associate_tld
    return if domain.blank?

    self.tld = Phish::Tld.find_or_create_from_domain(domain)
  end
end
