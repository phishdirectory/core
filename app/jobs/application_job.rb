# frozen_string_literal: true

class ApplicationJob < ActiveJob::Base
  # Queues, highest priority first (see config/solid_queue.yml):
  #   CRITICAL     - Security incidents, ops alerts. Processed immediately.
  #   WEBHOOKS     - External notifications. Time-sensitive delivery.
  #   EMAILS       - User-facing emails (magic links, welcome). Users are waiting.
  #   DEFAULT      - Normal operations (phish checks, reports).
  #   MAINTENANCE  - Cleanup jobs. Can be delayed during high load.
  #   LOW_PRIORITY - Retry jobs, background processing. Lowest urgency.
  #
  QUEUE_CRITICAL     = :critical
  QUEUE_WEBHOOKS     = :webhooks
  QUEUE_EMAILS       = :emails
  QUEUE_DEFAULT      = :default
  QUEUE_MAINTENANCE  = :maintenance
  QUEUE_LOW_PRIORITY = :low_priority

  retry_on ActiveRecord::Deadlocked, wait: :polynomially_longer, attempts: 5

  # Most jobs are safe to ignore if the underlying records are no longer available
  discard_on ActiveJob::DeserializationError

  retry_on Faraday::Error, wait: :polynomially_longer, attempts: 3

  retry_on ActiveRecord::ConnectionNotEstablished, wait: 5.seconds, attempts: 3

  # Phish::BaseService turns every Faraday error into its own error, so the
  # Faraday::Error rule above never sees a vendor timeout, 5xx or dropped
  # connection. Retry those here.
  retry_on Phish::BaseService::ServiceError, wait: :polynomially_longer, attempts: 3

  # A missing key and a "no record" answer are not temporary. Fail at once, as
  # before, so the job stays in the failed list for a person to see. Rails
  # checks the last handler first, so this must come after the retry_on above.
  #
  # A rate limit is temporary, but the wait above ignores its retry_after, and
  # each attempt spends quota again. A job that can wait for it says so itself,
  # as PhishServiceRetryJob does.
  rescue_from Phish::BaseService::AuthenticationError,
              Phish::BaseService::NotFoundError,
              Phish::BaseService::RateLimitError do |error|
    raise error
  end

  # Enqueue at most one job for a given key within the window.
  #
  # A popular domain can be queried thousands of times an hour. Without this
  # guard every one of those requests enqueues its own identical check job.
  #
  # This is a de-duplication optimization, not a correctness guarantee: if the
  # cache is unavailable it fails open and enqueues, which is the safe
  # direction. Returns true when this call enqueued the job.
  def self.enqueue_once(*args, key:, window: 10.minutes)
    cache_key = "enqueue_once:#{name}:#{key}"
    return false unless Rails.cache.write(cache_key, true, expires_in: window, unless_exist: true)

    perform_later(*args)
    true
  end
end
