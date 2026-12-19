# frozen_string_literal: true

require "ipaddr"
require "action_dispatch"

# Finds the client address of a request and stores it where
# request.remote_ip reads it (the "action_dispatch.remote_ip" env key). It
# takes the place of ActionDispatch::RemoteIp (config/application.rb), so
# Rack::Attack, lograge, the API request log and every other request.remote_ip
# get the same answer from this one place.
#
# In production a request comes through:
#
#   client -> Cloudflare -> Traefik on alastor -> tailnet -> arthur
#          -> Docker gateway -> Thruster -> Puma
#
# 1. Walk X-Forwarded-For from the right and skip the hops that we own:
#    loopback, the private ranges (the Docker network) and the tailnet. The
#    first address that is not ours is the edge: the peer that Traefik saw
#    and appended. Nothing that the client sends can be to the right of it.
# 2. If the edge is a Cloudflare address, the client is CF-Connecting-IP.
#    Cloudflare always replaces that header, so a client cannot set it.
# 3. If not, the request came to alastor directly. Traefik does not trust the
#    peer, so it replaced X-Forwarded-For, and the edge is the client. A
#    CF-Connecting-IP on such a request is the client's own and is ignored.
#
# The Cloudflare ranges are not trusted as hops. A request that a Cloudflare
# address sends (a Worker fetch, for example) carries an X-Forwarded-For that
# its sender wrote, so its leftmost entries mean nothing.
#
# The `Forwarded` header is never read (config/application.rb sets
# Rack::Request.forwarded_priority), and Traefik removes it. Client-IP is not
# read either, so a request cannot make this raise IpSpoofAttackError.
class ClientIp
  ENV_KEY = "action_dispatch.remote_ip"

  # Rails' defaults (loopback and the private ranges, which cover the Docker
  # gateway) and Tailscale's CGNAT range, where alastor's tailnet address is.
  OWN_HOPS = (ActionDispatch::RemoteIp::TRUSTED_PROXIES + [ IPAddr.new("100.64.0.0/10") ]).freeze

  # https://www.cloudflare.com/ips/ (checked 2026-12-18). The same list is in
  # jaspermayone/infra, nix/modules/services/traefik. Change both together.
  CLOUDFLARE = %w[
    173.245.48.0/20
    103.21.244.0/22
    103.22.200.0/22
    103.31.4.0/22
    141.101.64.0/18
    108.162.192.0/18
    190.93.240.0/20
    188.114.96.0/20
    197.234.240.0/22
    198.41.128.0/17
    162.158.0.0/15
    104.16.0.0/13
    104.24.0.0/14
    172.64.0.0/13
    131.0.72.0/22
    2400:cb00::/32
    2606:4700::/32
    2803:f800::/32
    2405:b500::/32
    2405:8100::/32
    2a06:98c0::/29
    2c0f:f248::/32
  ].map { |range| IPAddr.new(range) }.freeze

  def initialize(app)
    @app = app
  end

  def call(env)
    env[ENV_KEY] = self.class.resolve(env)
    @app.call(env)
  end

  class << self
    def resolve(env)
      peer = parse(env["REMOTE_ADDR"])
      return env["REMOTE_ADDR"].to_s if peer.nil?
      return peer.to_s unless own_hop?(peer)

      edge = nil
      env["HTTP_X_FORWARDED_FOR"].to_s.split(",").reverse_each do |entry|
        address = parse(entry)
        break if address.nil?

        if own_hop?(address)
          peer = address
        else
          edge = address
          break
        end
      end

      return peer.to_s if edge.nil?
      return edge.to_s unless cloudflare?(edge)

      (parse(env["HTTP_CF_CONNECTING_IP"]) || edge).to_s
    end

    private

    def parse(value)
      text = value.to_s.strip
      return if text.empty? || text.include?("/")

      IPAddr.new(text).native
    rescue IPAddr::Error
      nil
    end

    def own_hop?(address)
      OWN_HOPS.any? { |range| range.include?(address) }
    end

    def cloudflare?(address)
      CLOUDFLARE.any? { |range| range.include?(address) }
    end
  end
end
