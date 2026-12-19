# frozen_string_literal: true

class ApplicationJob < ActiveJob::Base
  # Queues (see config/queue.yml for the workers that run them):
  #   CRITICAL     - Security incidents, ops alerts. Processed immediately.
  #   WEBHOOKS     - External notifications. Time-sensitive delivery.
  #   EMAILS       - User-facing emails (magic links, welcome). Users are waiting.
  #   DEFAULT      - Normal operations (phish checks).
  #   MAINTENANCE  - Feed syncs and cleanup jobs.
  #   REPORTS      - Abuse report cases, submissions and PDFs. Slow: each one
  #                  waits on vendor APIs, mail or wkhtmltopdf.
  #   LOW_PRIORITY - Retry jobs, background processing. Lowest urgency.
  #
  # The first five have a worker of their own that never runs REPORTS or
  # LOW_PRIORITY, so a backlog of those cannot hold up checks and feed syncs.
  QUEUE_CRITICAL     = :critical
  QUEUE_WEBHOOKS     = :webhooks
  QUEUE_EMAILS       = :emails
  QUEUE_DEFAULT      = :default
  QUEUE_MAINTENANCE  = :maintenance
  QUEUE_REPORTS      = :reports
  QUEUE_LOW_PRIORITY = :low_priority

  # The other worker takes every queue, by priority and then age (a smaller
  # number runs first). A feed sync can queue thousands of checks at once, so
  # checks run at CHECK_PRIORITY, after reports, and vendor retries run at
  # LOW_PRIORITY, after the checks. Bulk imports keep the default, because a
  # user waits on them.
  CHECK_PRIORITY = 5
  LOW_PRIORITY = 10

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
  #
  # Keywords other than key, window and wait go to the job. With wait, the job
  # runs that much later. Keep window longer than wait, or a second call can
  # queue the job again before the first one ran.
  def self.enqueue_once(*args, key:, window: 10.minutes, wait: nil, **job_kwargs)
    return false unless Rails.cache.write(enqueue_once_key(key), true, expires_in: window, unless_exist: true)

    (wait ? set(wait: wait) : self).perform_later(*args, **job_kwargs)
    true
  end

  # Lets the next enqueue_once for key queue the job again, before the window
  # ends. A job calls it when it starts, so a later call is not lost.
  def self.release_once(key)
    Rails.cache.delete(enqueue_once_key(key))
  end

  def self.enqueue_once_key(key) = "enqueue_once:#{name}:#{key}"
end
