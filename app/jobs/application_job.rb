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

  # The other worker takes every queue, by priority and then age.
  # PhishServiceRetryJob runs at this priority, so a day of rate-limited vendor
  # retries cannot hold up reports. Scan collection and bulk imports keep the
  # default: a scan collected too late is dropped, and a user waits on imports.
  LOW_PRIORITY = 10

  retry_on ActiveRecord::Deadlocked, wait: :polynomially_longer, attempts: 5

  # Most jobs are safe to ignore if the underlying records are no longer available
  discard_on ActiveJob::DeserializationError

  retry_on Faraday::Error, wait: :polynomially_longer, attempts: 3

  retry_on ActiveRecord::ConnectionNotEstablished, wait: 5.seconds, attempts: 3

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
