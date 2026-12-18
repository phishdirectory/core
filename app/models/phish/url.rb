# frozen_string_literal: true

class Phish::Url < ApplicationRecord
  include Phish::Observable

  self.table_name = "phish_urls"
  set_public_id_prefix "url"

  observes :url, check_with: :check_url

  # Schemes are case insensitive, so "HTTP://evil.com" already has one and must
  # not get a second. Only the host is case insensitive; the path is kept as is.
  normalizes :url, with: (lambda do |value|
    url = value.to_s.strip
    url = "https://#{url}" unless url.match?(%r{\Ahttps?://}i)
    uri = URI.parse(url)
    uri.scheme = uri.scheme.downcase
    uri.host = uri.host&.downcase
    uri.to_s
  rescue URI::InvalidURIError
    url
  end)

  def self.valid_value?(value)
    uri = URI.parse(value.to_s)
    uri.is_a?(URI::HTTP) && uri.host.present?
  rescue URI::InvalidURIError
    false
  end

  def self.invalid_value_message = "must be a valid HTTP/HTTPS URL"

  def parsed_uri
    @parsed_uri ||= URI.parse(url)
  rescue URI::InvalidURIError
    nil
  end

  def domain = parsed_uri&.host

  def path = parsed_uri&.path

  def query_string = parsed_uri&.query

  def after_phishing_verdict
    WebhookService.notify_url_verdict(self, verdict)
    Report::CreateCaseJob.perform_later(self.class.name, id) if Flipper.enabled?(:auto_reporting)
  end

  private

  def api_attributes = { domain: domain }
end
