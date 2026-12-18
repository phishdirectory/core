# frozen_string_literal: true

require "whois"
require "whois/parser"

module Phish
  # Who registered a domain and when it expires, for the WHOIS API: RDAP
  # first, WHOIS when the registry has no RDAP record or cannot be reached.
  # Answers are kept in Rails.cache and in Phish::DomainRegistration.
  class DomainExpiryService < BaseService
    # Registries and WHOIS servers rate limit per client.
    rate_limit :minute, requests: 60, period: 1.minute
    rate_limit :daily, requests: 5000, period: 1.day

    class LookupError < ServiceError; end
    # Every source answered and none has a registration for the domain.
    class DomainNotFoundError < LookupError; end
    # A source could not be asked, so a missing record proves nothing.
    class UnavailableError < LookupError; end

    WHOIS_TRANSPORT_ERRORS = [
      Whois::ConnectionError, Whois::ResponseError, Timeout::Error, SocketError, SystemCallError
    ].freeze

    def lookup(domain)
      normalized = normalize_domain(domain)

      cached = read_cache(normalized)
      return cached if cached

      record = DomainRegistration.find_fresh(normalized) || with_rate_limit { save_registration(normalized) }
      record.to_lookup_hash.tap { |result| write_cache(normalized, result) }
    end

    # Stops at the first rate limit: every later domain would hit it too.
    def bulk_lookup(domains)
      results = {}
      errors = []

      domains.each do |domain|
        results[domain] = lookup(domain)
      rescue LookupError => e
        errors << { domain: domain, error: e.message }
      rescue RateLimitError => e
        errors << { domain: domain, error: "Rate limited", retry_after: e.retry_after }
        break
      end

      { results: results, errors: errors }
    end

    private

    def save_registration(domain)
      record = DomainRegistration.find_or_initialize_by(domain: domain)
      record.assign_attributes(**perform_lookup(domain), queried_at: Time.current)
      record.save!
      record
    rescue ActiveRecord::RecordInvalid => e
      log_error("Failed to save domain registration", e)
      record
    end

    # The registration attributes, in DomainRegistration's column names.
    def perform_lookup(domain)
      failures = []

      [ :rdap_lookup, :whois_lookup ].each do |source|
        result = send(source, domain)
        return result if result
      rescue RdapRecord::Unavailable, *WHOIS_TRANSPORT_ERRORS => e
        log_error("#{source} failed", e)
        failures << e.message
      end

      raise UnavailableError, "Registration lookup for #{domain} failed: #{failures.join('; ')}" if failures.any?

      raise DomainNotFoundError, "Could not find registration info for #{domain}"
    end

    def rdap_lookup(domain)
      log_info("Attempting RDAP lookup for #{domain}")
      record = RdapRecord.fetch(domain)
      return nil unless record

      {
        registrar: record.registrar_name,
        registrar_url: record.registrar_url,
        registered_at: record.registered_at,
        updated_at_registry: record.updated_at,
        expires_at: record.expires_at,
        nameservers: record.nameservers.compact.uniq,
        status: record.status.compact.uniq,
        dnssec: record.dnssec?,
        source: "rdap"
      }
    end

    # A TLD with no WHOIS server we can use has no answer here.
    def whois_lookup(domain)
      log_info("Attempting WHOIS lookup for #{domain}")
      record = Whois::Client.new.lookup(domain)
      return nil unless record

      parser = record.parser
      registrar = whois_value(parser, :registrar)

      {
        registrar: registrar&.name,
        registrar_url: registrar&.url,
        registered_at: whois_value(parser, :created_on),
        updated_at_registry: whois_value(parser, :updated_on),
        expires_at: whois_value(parser, :expires_on),
        nameservers: Array(whois_value(parser, :nameservers)).map { |ns| ns.respond_to?(:name) ? ns.name : ns.to_s }.compact.uniq,
        status: Array(whois_value(parser, :status)).compact.uniq,
        dnssec: false,
        source: "whois"
      }
    rescue Whois::ServerError => e
      log_info("WHOIS: no usable server for #{domain} (#{e.class.name.demodulize})")
      nil
    end

    # The parsers for many registries do not implement every property, and a
    # registry without a parser has none of them.
    def whois_value(parser, property)
      parser.public_send(property)
    rescue Whois::ParserError
      nil
    end

    def cache_key(domain)
      DomainRegistration.cache_key_for(domain)
    end

    def read_cache(domain)
      Rails.cache.read(cache_key(domain))
    end

    def write_cache(domain, result)
      Rails.cache.write(cache_key(domain), result, expires_in: DomainRegistration::CACHE_TTL)
    end
  end
end
