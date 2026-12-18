# frozen_string_literal: true

class Report::DomainLookup < ApplicationRecord
  self.table_name = "report_domain_lookups"

  CACHE_TTL = 24.hours

  belongs_to :matched_hosting_contact, class_name: "Report::AbuseContact", optional: true
  belongs_to :matched_registrar_contact, class_name: "Report::AbuseContact", optional: true

  validates :domain, presence: true, uniqueness: true

  # The registered name a lookup is stored under: "www." is the same
  # registration as the bare domain.
  def self.normalize_domain(domain)
    Phish::Domain.normalize(domain).delete_prefix("www.")
  end

  def self.for_domain(domain)
    find_by(domain: normalize_domain(domain))
  end

  def fresh?
    expires_at.present? && expires_at > Time.current
  end

  # Update matched contacts based on patterns
  #
  # Hosting is matched strongest signal first:
  #
  #   1. CNAME and reverse lookups name the platform or machine serving the
  #      page. A site on platform hosting resolves to a shared anycast address
  #      that belongs to a CDN, so these are often the only records that name
  #      the party who can take it down.
  #   2. The addresses name the network that owns them.
  #   3. Nameservers name only the DNS operator, which is frequently a
  #      different company: github.com delegates to Route 53 but is served by
  #      GitHub, so matching here first would report to the wrong party.
  #
  # MX is deliberately absent. It names who carries the mail, not who serves
  # the page; mail_hosts surfaces it for a human to route by hand.
  def match_contacts!
    self.matched_registrar_contact = Report::AbuseContact.find_for_registrar(registrar_name)
    self.matched_hosting_contact =
      Report::AbuseContact.find_for_hostnames(serving_hostnames) ||
      Report::AbuseContact.find_for_ip(resolved_addresses) ||
      Report::AbuseContact.find_for_hostnames(nameserver_hostnames)
    self.hosting_provider = matched_hosting_contact.name if matched_hosting_contact
    save!
  end

  # The contacts this lookup names, registrar first
  #
  # @return [Array<Report::AbuseContact>]
  def matched_contacts
    [ matched_registrar_contact, matched_hosting_contact ].compact.uniq
  end

  # Every address the domain resolves to, both families
  #
  # @return [Array<String>]
  def resolved_addresses
    Array(a_records) + Array(aaaa_records)
  end

  # Hostnames naming the party that serves the page
  #
  # @return [Array<String>]
  def serving_hostnames
    Report::DnsSweepService.serving_hostnames(dns_records || {})
  end

  # Hostnames naming the DNS operator, from the zone and from the registry
  #
  # @return [Array<String>]
  def nameserver_hostnames
    Report::Network.hostnames(Report::DnsSweepService.nameserver_hostnames(dns_records || {}) + Array(nameservers))
  end

  # The mail hosts for the domain, for routing the mail side of a report by hand
  #
  # @return [Array<String>]
  def mail_hosts
    Report::Network.hostnames(
      Array((dns_records || {})["MX"]).map { |mx| mx.is_a?(Hash) ? mx["exchange"] : mx }
    )
  end

  # Summary for case domain_info
  def to_summary
    {
      registrar_name: registrar_name,
      registrar_abuse_email: registrar_abuse_email,
      nameservers: nameservers,
      a_records: a_records,
      aaaa_records: aaaa_records,
      dns_records: dns_records,
      mail_hosts: mail_hosts,
      hosting_provider: hosting_provider,
      domain_created_at: domain_created_at&.iso8601,
      domain_expires_at: domain_expires_at&.iso8601,
      lookup_source: lookup_source,
      looked_up_at: looked_up_at&.iso8601
    }.compact
  end
end
