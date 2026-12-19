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

  # The URL without its user info, query string and fragment. These can hold
  # a password, a magic link or a reset token, so a URL that leaves the app
  # (a scan, a public feed) goes out without them. The path stays.
  def self.without_secrets(url)
    url.to_s.split(/[?#]/, 2).first.to_s.sub(%r{\A([a-z][a-z0-9+.-]*://)[^/]*@}i, '\\1')
  end

  def parsed_uri
    @parsed_uri ||= URI.parse(url)
  rescue URI::InvalidURIError
    nil
  end

  def domain = parsed_uri&.host

  def path = parsed_uri&.path

  def query_string = parsed_uri&.query

  def shortened? = Phish::LinkShortener.shortener?(domain)

  # Where a shortened link leads, once a check has expanded it.
  def destination_domain
    URI.parse(expanded_url).host if expanded_url.present?
  rescue URI::InvalidURIError
    nil
  end

  # A shortened link is expanded first, and the vendors check where it leads.
  # A link that will not expand is checked as it is.
  def check!(...)
    expand! if shortened?
    super
  end

  def checked_value = expanded_url.presence || url

  def expand!
    expansion = Phish::LinkShortener.expand(url)
    update!(expanded_url: expansion.destination) if expansion.expanded?
    expansion
  end

  def after_phishing_verdict
    WebhookService.notify_url_verdict(self, verdict)
    Report::CreateCaseJob.perform_later(self.class.name, id) if Flipper.enabled?(:auto_reporting)
  end

  private

  def api_attributes = { domain: domain, was_shortened: shortened?, expanded_url: expanded_url }
end
