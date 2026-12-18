# frozen_string_literal: true

module Report
  # Resolves the full DNS picture for a domain.
  #
  # A report is only useful if it reaches the party that can act on it, and no
  # single record names that party. The addresses find a host that runs its own
  # ranges; a CNAME names a platform whose addresses are shared anycast ones; a
  # reverse lookup names the host when the forward records do not; MX names who
  # carries the mail side. Sweeping the zone gives the matcher hostnames to work
  # with and gives a human the evidence to route a report by hand.
  #
  # Usage:
  #   records = Report::DnsSweepService.new.sweep("example.com")
  #   records["CNAME"]  # => ["site.vercel-dns.com"]
  #
  # Not swept: DNSKEY and DS have no typed class in Resolv and say nothing about
  # who to report to, and SRV is only meaningful under a _service._proto label
  # rather than on the domain itself.
  class DnsSweepService < BaseService
    TIMEOUT = 5

    # Reverse lookups cost one query per address, so cap how many are tried.
    MAX_REVERSE_LOOKUPS = 4

    # What a resolver can raise: no answer, no reply in time, or no network.
    # Resolv::ResolvTimeout is a Timeout::Error.
    LOOKUP_ERRORS = [ Resolv::ResolvError, Timeout::Error, SocketError, SystemCallError, IOError ].freeze

    RECORD_TYPES = {
      "A" => Resolv::DNS::Resource::IN::A,
      "AAAA" => Resolv::DNS::Resource::IN::AAAA,
      "CNAME" => Resolv::DNS::Resource::IN::CNAME,
      "NS" => Resolv::DNS::Resource::IN::NS,
      "MX" => Resolv::DNS::Resource::IN::MX,
      "TXT" => Resolv::DNS::Resource::IN::TXT,
      "SOA" => Resolv::DNS::Resource::IN::SOA,
      "CAA" => Resolv::DNS::Resource::IN::CAA
    }.freeze

    # Records keyed by type, with empty types left out.
    def sweep(domain)
      domain = Report::Network.hostname(domain)
      return {} if domain.nil?

      records = {}

      Timeout.timeout(TIMEOUT) do
        Resolv::DNS.open do |dns|
          RECORD_TYPES.each do |label, resource|
            values = resolve(dns, domain, label, resource)
            records[label] = values if values.present?
          end
        end
      end

      records["PTR"] = reverse_lookups(records)
      records.compact_blank
    rescue *LOOKUP_ERRORS => e
      # A domain that does not resolve is still worth reporting on its
      # registration record, so a failed sweep degrades to what was collected.
      log_warn("DNS sweep failed for #{domain}", e)
      records || {}
    end

    # Hostnames that name the party serving the content.
    #
    # A CNAME target and a reverse lookup both name the machine or platform the
    # page is actually served from, which is who can take it down.
    #
    # Takes the output of #sweep and returns lowercased hostnames without the
    # trailing dot.
    def self.serving_hostnames(records)
      records = records.to_h.with_indifferent_access

      Report::Network.hostnames(
        Array(records["CNAME"]) +
        Array(records["PTR"]).map { |_address, name| name }
      )
    end

    # Hostnames that name only the DNS operator.
    #
    # This is the weakest signal for who hosts a page and is tried last:
    # github.com delegates to Route 53 but is served by GitHub, so matching on
    # nameservers first would send the report to the wrong company.
    def self.nameserver_hostnames(records)
      Report::Network.hostnames(records.to_h.with_indifferent_access["NS"])
    end

    private

    def resolve(dns, domain, label, resource)
      records = dns.getresources(domain, resource)

      case label
      when "A", "AAAA" then records.map { |r| r.address.to_s }
      when "CNAME", "NS" then records.map { |r| r.name.to_s }
      when "MX" then records.map { |r| { "preference" => r.preference, "exchange" => r.exchange.to_s } }
      when "TXT" then records.map { |r| r.strings.join }
      when "SOA" then soa(records.first)
      when "CAA" then records.map { |r| { "flags" => r.flags, "tag" => r.tag, "value" => r.value } }
      end
    rescue *LOOKUP_ERRORS => e
      log_warn("Could not resolve #{label} for #{domain}", e)
      nil
    end

    def soa(record)
      return nil if record.nil?

      {
        "mname" => record.mname.to_s,
        "rname" => record.rname.to_s,
        "serial" => record.serial
      }
    end

    # A reverse lookup often names the host outright, which is what a shared
    # address cannot do.
    def reverse_lookups(records)
      addresses = (Array(records["A"]) + Array(records["AAAA"])).first(MAX_REVERSE_LOOKUPS)
      return {} if addresses.empty?

      addresses.each_with_object({}) do |address, names|
        name = reverse_lookup(address)
        names[address] = name if name.present?
      end
    end

    def reverse_lookup(address)
      Timeout.timeout(TIMEOUT) { Resolv.getname(address) }
    rescue *LOOKUP_ERRORS
      # Most addresses have no PTR record, so a miss is not worth a log line.
      nil
    end
  end
end
