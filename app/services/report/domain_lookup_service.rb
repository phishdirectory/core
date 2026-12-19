# frozen_string_literal: true

module Report
  # Looks up who registered a domain and who hosts it: RDAP first, WHOIS when
  # the registry has no RDAP record or cannot be reached.
  class DomainLookupService < BaseService
    def lookup(domain)
      domain = Report::DomainLookup.normalize_domain(domain)

      cached = Report::DomainLookup.for_domain(domain)
      return cached if cached&.fresh?

      result = registration(domain) || {}

      # The hosting provider is named by the zone, not by the registration
      # record, so sweep the full host, even when the registry had nothing.
      result[:dns_records] = DnsSweepService.new(logger: logger).sweep(domain)
      save_lookup(domain, result)
    end

    private

    # The registry only knows the registered domain, so "a.b.example.com" is
    # looked up as "example.com". A host on a platform's shared domain, such
    # as "x.vercel.app", gets no lookup: the registry record names the
    # platform's own registrar, who cannot act on one of its tenants.
    def registration(domain)
      if Report::DomainLookup.platform_tenant?(domain)
        log_info("#{domain} is a tenant of a hosting platform, skipping the registry")
        return nil
      end

      registered = Report::DomainLookup.registered_domain(domain)
      result = lookup_rdap(registered) || lookup_whois(registered)
      log_info("No registration data found for #{registered}") unless result
      result
    end

    def lookup_rdap(domain)
      log_info("Looking up #{domain} via RDAP")
      record = Phish::RdapRecord.fetch(domain)
      record && rdap_result(record)
    rescue Phish::RdapRecord::Unavailable => e
      log_error("RDAP lookup failed", e)
      nil
    end

    def lookup_whois(domain)
      log_info("Looking up #{domain} via WHOIS")

      record = Whois.whois(domain)
      return nil if record.nil? || record.content.blank?

      parser = record.parser
      return nil unless parser.registered?

      {
        lookup_source: "whois",
        registrar_name: extract_whois_registrar(parser),
        registrar_iana_id: parser.registrar&.id,
        registrar_abuse_email: extract_whois_abuse_email(parser, record),
        registrar_abuse_phone: parser.registrar&.respond_to?(:phone) ? parser.registrar.phone : nil,
        domain_created_at: parser.created_on,
        domain_expires_at: parser.expires_on,
        nameservers: parser.nameservers&.map(&:name) || [],
        raw_whois: record.content.truncate(50_000)
      }
    rescue Whois::ParserNotFound
      log_debug("No WHOIS parser available for #{domain}")
      nil
    rescue Whois::Error, Timeout::Error => e
      log_error("WHOIS lookup failed", e)
      nil
    end

    def extract_whois_registrar(parser)
      return parser.registrar.name if parser.registrar&.respond_to?(:name) && parser.registrar.name.present?
      return parser.registrar.organization if parser.registrar&.respond_to?(:organization)

      nil
    end

    def extract_whois_abuse_email(parser, record)
      # Try structured abuse contact first
      if parser.respond_to?(:technical_contacts) && parser.technical_contacts.any?
        email = parser.technical_contacts.first&.email
        return email if email.present? && email.include?("abuse")
      end

      if parser.respond_to?(:admin_contacts) && parser.admin_contacts.any?
        email = parser.admin_contacts.first&.email
        return email if email.present?
      end

      # Fallback: scan raw WHOIS for abuse email
      content = record.content.to_s
      if (match = content.match(/abuse.*?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i))
        return match[1].downcase
      end

      if (match = content.match(/Registrar Abuse.*?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i))
        return match[1].downcase
      end

      nil
    end

    def rdap_result(record)
      {
        lookup_source: "rdap",
        registrar_name: record.registrar_name,
        registrar_iana_id: record.registrar_iana_id,
        registrar_abuse_email: record.abuse_email,
        registrar_abuse_phone: record.abuse_phone,
        domain_created_at: record.registered_at,
        domain_expires_at: record.expires_at,
        nameservers: record.nameservers,
        raw_rdap: record.document
      }
    end

    def save_lookup(domain, result)
      lookup = Report::DomainLookup.find_or_initialize_by(domain: domain)

      attrs = {
        registrar_name: result[:registrar_name],
        registrar_iana_id: result[:registrar_iana_id],
        registrar_abuse_email: result[:registrar_abuse_email],
        registrar_abuse_phone: result[:registrar_abuse_phone],
        domain_created_at: result[:domain_created_at],
        domain_expires_at: result[:domain_expires_at],
        nameservers: result[:nameservers],
        dns_records: result[:dns_records] || {},
        lookup_source: result[:lookup_source],
        looked_up_at: Time.current,
        # Without registry data the lookup is not kept: the next case asks again.
        expires_at: result[:lookup_source] ? Phish::DomainRegistration::CACHE_TTL.from_now : Time.current
      }

      # A registry that did not answer this time leaves what an earlier
      # lookup learned in place.
      attrs = attrs.slice(:dns_records, :looked_up_at, :expires_at) unless result[:lookup_source]

      if result[:lookup_source] == "rdap"
        attrs[:raw_rdap] = result[:raw_rdap]
      elsif result[:lookup_source] == "whois"
        attrs[:raw_whois] = result[:raw_whois]
      end

      lookup.assign_attributes(attrs)
      begin
        lookup.match_contacts!
      rescue ActiveRecord::RecordNotUnique
        # Another job saved this domain first: update its row instead.
        lookup = Report::DomainLookup.find_by!(domain: domain)
        lookup.assign_attributes(attrs)
        lookup.match_contacts!
      end

      log_info("Saved lookup for #{domain} (registrar: #{lookup.registrar_name})")

      lookup
    end
  end
end
