# frozen_string_literal: true

# Shared rate limiting functionality for external API services
# Uses Rails.cache for distributed rate limit tracking
#
# Usage in a service:
#   class MyService < Phish::BaseService
#     include RateLimitable
#
#     rate_limit :default,    requests: 100, period: 1.minute
#     rate_limit :daily,      requests: 1000, period: 1.day
#
#     def call
#       with_rate_limit do
#         # API call here
#       end
#     end
#   end
#
module RateLimitable
  extend ActiveSupport::Concern

  class RateLimitExceeded < StandardError
    attr_reader :limit_name, :retry_after, :limit, :remaining

    def initialize(limit_name:, retry_after:, limit:, remaining: 0)
      @limit_name = limit_name
      @retry_after = retry_after
      @limit = limit
      @remaining = remaining
      super("Rate limit '#{limit_name}' exceeded. Retry after #{retry_after} seconds.")
    end
  end

  included do
    class_attribute :_rate_limits, default: {}
  end

  class_methods do
    # Define a rate limit for this service
    #
    # @param name [Symbol] Unique name for this limit (e.g., :minute, :daily)
    # @param requests [Integer] Maximum requests allowed
    # @param period [ActiveSupport::Duration] Time window
    #
    def rate_limit(name, requests:, period:)
      self._rate_limits = _rate_limits.merge(
        name => { requests: requests, period: period.to_i }
      )
    end
  end

  # Execute block if rate limits allow, otherwise raise RateLimitExceeded
  #
  # Claims quota before making the call, so two workers cannot both see the
  # last free slot. A request that is then abandoned still costs quota, which
  # is the safe direction to be wrong in: an under-used allowance is better
  # than a banned key.
  def with_rate_limit(action: :default)
    reserve_rate_limit!(action: action)
    yield
  end

  private

  # Takes one slot from every configured window, atomically, and hands back
  # anything it already took if a later window turns out to be exhausted.
  def reserve_rate_limit!(action: :default)
    claimed = []

    _rate_limits.each do |name, config|
      count = claim_slot(rate_limit_key(name, action), config[:period])

      if count > config[:requests]
        release(claimed)
        raise RateLimitExceeded.new(
          limit_name: name,
          retry_after: config[:period],
          limit: config[:requests],
          remaining: 0
        )
      end

      claimed << [ rate_limit_key(name, action), config[:period] ]
    end
  end

  # A single atomic increment. The previous read-then-write left a window in
  # which two callers both saw zero and both wrote 1, and re-created an expired
  # key through `increment` without a TTL, which could pin a service as rate
  # limited indefinitely.
  def claim_slot(key, period)
    Rails.cache.increment(key, 1, expires_in: period) || begin
      # Some stores return nil when the key is absent rather than creating it.
      Rails.cache.write(key, 1, expires_in: period, unless_exist: true)
      Rails.cache.increment(key, 0, expires_in: period).to_i.nonzero? || 1
    end
  end

  # Hands back the slots a refused call already claimed. Each one carries the
  # period of its window, because a cache store re-creates a counter that is
  # gone with the options it is given: without an expiry the new counter never
  # expires, and from then on the window can only grow and refuse every call,
  # whatever the vendor's quota says. On 2026-12-20 that locked eight vendors
  # out of production for good.
  #
  # A counter that is gone comes back negative, and with a fresh period from
  # that moment rather than the remainder of the window that ended, so that
  # window admits one more call for each hand-back that straddled the expiry.
  # For a released :daily window, as EmailRep and Pulsedive have, that lasts a
  # day. It is left as it is, because no patch here is exact: deleting the
  # counter races with a claim made in between, and compensating with an
  # increment cannot tell a stale hand-back from a real one. Issue #180 carries
  # the fix, which is to put the window in the key.
  def release(claimed)
    claimed.each { |key, period| Rails.cache.decrement(key, 1, expires_in: period) }
  end

  def rate_limit_key(limit_name, action)
    "rate_limit:#{service_name}:#{action}:#{limit_name}"
  end
end
