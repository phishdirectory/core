# frozen_string_literal: true

require "ipaddr"
require "resolv"

# Decides whether a webhook URL is safe to call.
#
# Webhook URLs are supplied by services, and the worker calls them from inside
# our network. Without a check, a service can point one at 127.0.0.1, at a
# private range, or at the cloud metadata endpoint on 169.254.169.254 and use
# our own worker to reach things it cannot reach itself.
#
# The check runs twice: once when the URL is saved, and again immediately
# before delivery, because the name can resolve somewhere else by then.
class WebhookAddressPolicy
  BLOCKED_RANGES = [
    IPAddr.new("0.0.0.0/8"),        # this network
    IPAddr.new("10.0.0.0/8"),       # private
    IPAddr.new("127.0.0.0/8"),      # loopback
    IPAddr.new("169.254.0.0/16"),   # link local, includes cloud metadata
    IPAddr.new("172.16.0.0/12"),    # private
    IPAddr.new("192.168.0.0/16"),   # private
    IPAddr.new("100.64.0.0/10"),    # carrier grade NAT
    IPAddr.new("192.0.0.0/24"),     # IETF protocol assignments
    IPAddr.new("198.18.0.0/15"),    # benchmarking
    IPAddr.new("224.0.0.0/4"),      # multicast
    IPAddr.new("::/128"),           # unspecified, reaches localhost on Linux
    IPAddr.new("::1/128"),          # loopback
    IPAddr.new("ff00::/8"),         # multicast
    IPAddr.new("fc00::/7"),         # unique local
    IPAddr.new("fe80::/10")         # link local
  ].freeze

  # These IPv6 prefixes carry an IPv4 address that the traffic reaches.
  NAT64 = IPAddr.new("64:ff9b::/96")
  SIX_TO_FOUR = IPAddr.new("2002::/16")

  BLOCKED_HOSTNAMES = %w[localhost metadata.google.internal].freeze

  class << self
    # Anything with getaddresses(host) returning address strings. Tests swap
    # it so the suite does not depend on DNS.
    attr_writer :resolver

    def resolver
      @resolver || Resolv
    end

    # Cheap checks only: a literal IP in a blocked range, or an obviously
    # local name. Does no DNS, so it is safe to call from a validation.
    def obviously_internal?(url)
      host = host_for(url)
      return true if host.blank?
      return true if BLOCKED_HOSTNAMES.include?(host.downcase)
      return true if host.downcase.end_with?(".localhost", ".internal", ".local")

      literal = parse_ip(host)
      literal ? blocked_ip?(literal) : false
    end

    # Full check including DNS resolution. Used at delivery time.
    def internal?(url)
      return true if obviously_internal?(url)

      addresses = resolve(host_for(url))
      # A name we cannot resolve is treated as unsafe: we would rather drop a
      # delivery than follow a name we know nothing about.
      return true if addresses.empty?

      addresses.any? { |address| blocked_ip?(address) }
    end

    # An IPv6 address that carries an IPv4 address (::ffff:127.0.0.1,
    # 64:ff9b::7f00:1, 2002:7f00:1::) reaches the IPv4 host, so it is judged
    # as that IPv4 address.
    def blocked_ip?(address)
      address = embedded_ipv4(address) || address
      BLOCKED_RANGES.any? { |range| range.include?(address) }
    end

    private

    def embedded_ipv4(address)
      return unless address.ipv6?

      if address.ipv4_mapped? || NAT64.include?(address)
        IPAddr.new(address.to_i & 0xffff_ffff, Socket::AF_INET)
      elsif SIX_TO_FOUR.include?(address)
        IPAddr.new((address.to_i >> 80) & 0xffff_ffff, Socket::AF_INET)
      end
    end

    def host_for(url)
      URI.parse(url.to_s).host
    rescue URI::InvalidURIError
      nil
    end

    def parse_ip(host)
      IPAddr.new(host)
    rescue IPAddr::InvalidAddressError, IPAddr::AddressFamilyError
      nil
    end

    def resolve(host)
      return [] if host.blank?

      resolver.getaddresses(host).filter_map { |address| parse_ip(address) }
    rescue Resolv::ResolvError, Resolv::ResolvTimeout, SocketError, SystemCallError
      []
    end
  end
end
