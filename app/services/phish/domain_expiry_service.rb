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

      db_record = DomainRegistration.find_fresh(normalized)
      if db_record
        write_cache(normalized, serialize_record(db_record))
        return serialize_record(db_record)
      end

      with_rate_limit do
        result = perform_lookup(normalized)
        save_result(normalized, result)
        result
      end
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

      build_lookup_result(
        domain: domain,
        registrar: record.registrar_name,
        registrar_url: record.registrar_url,
        registered_at: record.registered_at,
        updated_at: record.updated_at,
        expires_at: record.expires_at,
        nameservers: record.nameservers,
        status: record.status,
        dnssec: record.dnssec?,
        source: "rdap"
      )
    end

    # A TLD with no WHOIS server we can use has no answer here.
    def whois_lookup(domain)
      log_info("Attempting WHOIS lookup for #{domain}")
      record = Whois::Client.new.lookup(domain)
      return nil unless record

      parser = record.parser
      registrar = whois_value(parser, :registrar)

      build_lookup_result(
        domain: domain,
        registrar: registrar&.name,
        registrar_url: registrar&.url,
        registered_at: whois_value(parser, :created_on),
        updated_at: whois_value(parser, :updated_on),
        expires_at: whois_value(parser, :expires_on),
        nameservers: Array(whois_value(parser, :nameservers)).map { |ns| ns.respond_to?(:name) ? ns.name : ns.to_s },
        status: Array(whois_value(parser, :status)),
        dnssec: false,
        source: "whois"
      )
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

    def build_lookup_result(domain:, registrar:, registrar_url:, registered_at:, updated_at:, expires_at:,
                            nameservers:, status:, dnssec:, source:)
      registered_at = parse_datetime(registered_at)
      updated_at = parse_datetime(updated_at)
      expires_at = parse_datetime(expires_at)

      {
        domain: domain,
        registrar: registrar,
        registrar_url: registrar_url,
        registered_at: registered_at&.iso8601,
        updated_at: updated_at&.iso8601,
        expires_at: expires_at&.iso8601,
        domain_age_days: registered_at ? ((Time.current - registered_at) / 1.day).to_i : nil,
        days_until_expiry: expires_at ? ((expires_at - Time.current) / 1.day).to_i : nil,
        nameservers: nameservers.compact.uniq,
        status: status.compact.uniq,
        dnssec: dnssec,
        source: source,
        queried_at: Time.current.iso8601
      }
    end

    def save_result(domain, result)
      record = DomainRegistration.find_or_initialize_by(domain: domain)
      record.assign_attributes(
        registrar: result[:registrar],
        registrar_url: result[:registrar_url],
        registered_at: parse_datetime(result[:registered_at]),
        updated_at_registry: parse_datetime(result[:updated_at]),
        expires_at: parse_datetime(result[:expires_at]),
        nameservers: result[:nameservers],
        status: result[:status],
        dnssec: result[:dnssec],
        source: result[:source],
        queried_at: Time.current
      )
      record.save!

      write_cache(domain, result)
      result
    rescue ActiveRecord::RecordInvalid => e
      log_error("Failed to save domain registration", e)
      result
    end

    def serialize_record(record)
      {
        domain: record.domain,
        registrar: record.registrar,
        registrar_url: record.registrar_url,
        registered_at: record.registered_at&.iso8601,
        updated_at: record.updated_at_registry&.iso8601,
        expires_at: record.expires_at&.iso8601,
        domain_age_days: record.domain_age_days,
        days_until_expiry: record.days_until_expiry,
        nameservers: record.nameservers,
        status: record.status,
        dnssec: record.dnssec,
        source: record.source,
        queried_at: record.queried_at.iso8601
      }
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

    def parse_datetime(value)
      return nil if value.blank?
      return value if value.is_a?(Time) || value.is_a?(DateTime)

      Time.parse(value.to_s)
    rescue ArgumentError
      nil
    end
  end
end
