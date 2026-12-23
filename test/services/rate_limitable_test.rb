# frozen_string_literal: true

require "test_helper"

# Quota used to be checked, then the call made, then the counter incremented.
# Two workers could both read a value below the limit, both call the vendor,
# and both then increment.
class RateLimitableTest < ActiveSupport::TestCase
  class Limited
    include RateLimitable

    rate_limit :per_minute, requests: 3, period: 60

    def initialize(name)
      @name = name
    end

    def service_name = @name

    def call
      with_rate_limit { :called }
    end
  end

  class TwoWindows
    include RateLimitable

    rate_limit :per_minute, requests: 5, period: 60
    rate_limit :daily, requests: 2, period: 86_400

    def initialize(name)
      @name = name
    end

    def service_name = @name

    def call
      with_rate_limit { :called }
    end
  end

  # A cache that drops one key as soon as it is incremented, as Solid Cache
  # can when it evicts by size.
  class EvictingStore < SimpleDelegator
    def initialize(store, key_to_drop)
      super(store)
      @key_to_drop = key_to_drop
    end

    def increment(name, *args, **options)
      __getobj__.increment(name, *args, **options).tap do
        __getobj__.delete(@key_to_drop) if name == @key_to_drop
      end
    end
  end

  setup do
    @original_cache = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new
    @service = Limited.new("limited-#{SecureRandom.hex(4)}")
  end

  teardown do
    Rails.cache = @original_cache
  end

  test "calls within the limit are allowed" do
    3.times { assert_equal :called, @service.call }
  end

  test "the call past the limit is refused" do
    3.times { @service.call }

    assert_raises(RateLimitable::RateLimitExceeded) { @service.call }
  end

  test "quota is consumed before the call, not after" do
    # If quota were only consumed on success, a raising call would be free and
    # a failing upstream could be hammered without limit.
    3.times do
      @service.with_rate_limit { raise "upstream boom" }
    rescue RuntimeError
      nil
    end

    assert_raises(RateLimitable::RateLimitExceeded) { @service.call }
  end

  test "concurrent callers cannot both claim the last slot" do
    mutex = Mutex.new
    granted = 0

    threads = 10.times.map do
      Thread.new do
        @service.call
        mutex.synchronize { granted += 1 }
      rescue RateLimitable::RateLimitExceeded
        nil
      end
    end
    threads.each(&:join)

    assert_equal 3, granted,
                 "exactly the configured number of callers should get through"
  end

  test "a separate service has its own budget" do
    other = Limited.new("other-#{SecureRandom.hex(4)}")
    3.times { @service.call }

    assert_equal :called, other.call
  end

  # A later window refusing a call hands the earlier windows' quota back. That
  # counter can be gone by then: claim_slot keeps the expiry an existing
  # counter already had, so one claimed in the last moments of its window ends
  # during the cache round trips that follow, and Solid Cache can evict it as
  # well. The hand-back used to pass no expiry, and both Solid Cache and
  # MemoryStore re-create an absent counter with the options they are given, so
  # with no expires_in the new counter never expires. From then on it only
  # grows, and the service is refused for ever, whatever the vendor's quota
  # says. On 2026-12-20 the weekly full feed syncs spent several daily quotas,
  # every one of those refusals handed a minute slot back, and eight vendors
  # were locked out of production for good.
  test "quota handed back for a counter the cache dropped still expires" do
    service = TwoWindows.new("two-#{SecureRandom.hex(4)}")
    minute_key = service.send(:rate_limit_key, :per_minute, :default)
    2.times { service.call }

    Rails.cache = EvictingStore.new(Rails.cache, minute_key)
    assert_raises(RateLimitable::RateLimitExceeded) { service.call }
    Rails.cache = Rails.cache.__getobj__

    travel 61.seconds

    assert_nil Rails.cache.read(minute_key),
               "a counter handed back for a window the cache dropped must still expire"
  end

  # The fix rests on the store ignoring expires_in for a counter that is still
  # live. A store that honoured it would slide a busy vendor's window forward on
  # every hand-back, so that counter would in practice never expire: the same
  # bug in a softer form, and the tests above would all still pass.
  test "handing a slot back does not push a live window forward" do
    service = TwoWindows.new("two-#{SecureRandom.hex(4)}")
    minute_key = service.send(:rate_limit_key, :per_minute, :default)
    2.times { service.call }

    travel 50.seconds
    assert_raises(RateLimitable::RateLimitExceeded) { service.call }
    travel 11.seconds

    assert_nil Rails.cache.read(minute_key),
               "the window must end 60 seconds after it opened, not 60 after the hand-back"
  end

  test "the slot a refused call claimed is handed back" do
    service = TwoWindows.new("two-#{SecureRandom.hex(4)}")
    2.times { service.call }

    # The third call claims a minute slot, then the daily window refuses it.
    assert_raises(RateLimitable::RateLimitExceeded) { service.call }

    assert_equal 2, Rails.cache.read(service.send(:rate_limit_key, :per_minute, :default)),
                 "the minute slot the refused call claimed must not stay spent"
  end

  # DomainExpiryService, Pulsedive and Hybrid Analysis have a cache_key(domain)
  # of their own, which used to replace the limiter's and raise ArgumentError.
  test "a service with its own cache_key still passes the limiter" do
    service = Class.new(Limited) { def cache_key(domain) = "own:#{domain}" }.new("own-#{SecureRandom.hex(4)}")

    assert_equal :called, service.call
  end
end
