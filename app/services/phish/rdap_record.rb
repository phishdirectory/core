# frozen_string_literal: true

require "rdap"

module Phish
  # A domain's RDAP record (RFC 9083), fetched from the registry that the
  # IANA bootstrap file names for its TLD. Both registration lookups read it:
  # the WHOIS API (DomainExpiryService) and the report pipeline
  # (Report::DomainLookupService).
  class RdapRecord
    TIMEOUT = 10

    # The registry could not be asked, or gave no usable answer.
    class Unavailable < StandardError; end

    # Net::HTTP failures the rdap gem lets through unwrapped.
    TRANSPORT_ERRORS = [ Timeout::Error, SocketError, SystemCallError, IOError, Net::HTTPBadResponse ].freeze

    # nil when the registry has no record of the domain.
    def self.fetch(domain)
      new(RDAP.domain(domain, timeout: TIMEOUT, headers: { "User-Agent" => PhishDirectory::USER_AGENT }))
    rescue RDAP::NotFound
      nil
    rescue RDAP::Error, *TRANSPORT_ERRORS => e
      raise Unavailable, "RDAP lookup for #{domain} failed: #{e.class}: #{e.message}"
    end

    attr_reader :document

    def initialize(document)
      @document = document.is_a?(Hash) ? document : {}
    end

    def registrar_name
      registrar && (vcard_value(registrar, "fn") || registrar["handle"])
    end

    def registrar_url = registrar && vcard_value(registrar, "url")

    def registrar_iana_id
      registrar && Array(registrar["publicIds"]).find { |id| id["type"] == "IANA Registrar ID" }&.dig("identifier")
    end

    def abuse_email = abuse_vcard_value("email")

    def abuse_phone = abuse_vcard_value("tel")

    def registered_at = event_time("registration")

    def updated_at = event_time("last changed")

    def expires_at = event_time("expiration")

    def nameservers = Array(document["nameservers"]).filter_map { |ns| ns["ldhName"] }

    def status = Array(document["status"])

    def dnssec? = document.dig("secureDNS", "delegationSigned") == true

    private

    def entities = Array(document["entities"])

    def registrar
      @registrar ||= entities.find { |entity| Array(entity["roles"]).include?("registrar") }
    end

    def abuse_vcard_value(property)
      entities
        .select { |entity| Array(entity["roles"]).include?("abuse") }
        .lazy.filter_map { |entity| vcard_value(entity, property) }.first
    end

    # An entity's contact card is jCard (RFC 7095):
    # ["vcard", [[name, params, type, value], ...]].
    def vcard_value(entity, property)
      vcard = entity["vcardArray"]
      return nil unless vcard.is_a?(Array) && vcard[1].is_a?(Array)

      vcard[1].find { |field| field.is_a?(Array) && field[0] == property }&.dig(3)
    end

    def event_time(action)
      date = Array(document["events"]).find { |event| event["eventAction"] == action }&.dig("eventDate")
      date.present? ? Time.zone.parse(date) : nil
    rescue ArgumentError
      nil
    end
  end
end
