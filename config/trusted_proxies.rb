# frozen_string_literal: true

require "ipaddr"
require "action_dispatch"

# The proxies between a client and Puma in production, so that
# request.remote_ip (and Rack::Attack, see config/initializers/rack_attack.rb)
# is the client and not the last proxy:
#
#   client -> Cloudflare -> Traefik on alastor -> tailnet -> arthur
#          -> Docker gateway -> Thruster -> Puma
#
# Cloudflare appends the client to X-Forwarded-For. Traefik trusts
# Cloudflare's ranges, keeps the header and appends the Cloudflare edge.
# Thruster appends the Docker gateway (a private address). Rails walks the
# list from the right and skips every trusted address, so all three hops have
# to be trusted here. A client that sends its own X-Forwarded-For only adds
# addresses to the left of the one Cloudflare saw, so it cannot pick its
# remote_ip.
#
# Cloudflare's ranges are https://www.cloudflare.com/ips/ (checked
# 2026-12-18). The same list is in jaspermayone/infra,
# nix/modules/services/traefik. Change both together.
module TrustedProxies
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

  # Tailscale's CGNAT range, where alastor's tailnet address is.
  TAILNET = [ IPAddr.new("100.64.0.0/10") ].freeze

  # Rails' defaults (loopback and the private ranges, which cover the Docker
  # gateway) plus the two above.
  ALL = (ActionDispatch::RemoteIp::TRUSTED_PROXIES + CLOUDFLARE + TAILNET).freeze
end
