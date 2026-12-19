# frozen_string_literal: true

# Reads a scan that a vendor left pending during a check, and scores its answer
# together with the answers that check stored.
#
# Cloudflare's URL Scanner took around 142 seconds to make a report readable
# when measured against the live API, and stops answering 409 for that URL well
# before then. A later check therefore submits a fresh scan rather than finding
# the finished one, so this job is the only way that verdict arrives.
#
# It runs with the checks, in the first worker: a collection that waits
# behind a report backlog past MAX_DELAY loses its verdict.
class PhishScanCollectJob < ApplicationJob
  queue_as QUEUE_DEFAULT

  # Anything shorter than the 142 seconds above mostly reschedules itself.
  COLLECT_AFTER = 3.minutes

  # A scan that is not ready, or a vendor that failed for a moment, is
  # rescheduled rather than retried, so the wait grows without holding a worker.
  MAX_ATTEMPTS = 3

  # A verdict that arrives later than this after the check is no longer news,
  # and a long rate limit would otherwise hold the scan for hours.
  MAX_DELAY = 1.hour

  # A missing key needs a person, not another attempt.
  discard_on Phish::BaseService::AuthenticationError
  discard_on Phish::ServiceFactory::UnknownService

  # checked_at is when the check that left the scan pending ran.
  def perform(record_type:, record_id:, service_name:, scan_id:, attempt: 1, checked_at: Time.current)
    record = Phish::Observable.kind(record_type).find_by(id: record_id)
    return unless record
    # A trusted source's classification stands until the next full check.
    return if record.verdict&.trusted_source

    service = Phish::ServiceFactory.build(service_name)
    answer = service.collect(scan_id: scan_id, kind: record_type, key: record.observed_value)
    return reschedule(attempt, checked_at) unless answer

    record.recheck!(service_name, answer: answer)
  rescue Phish::BaseService::AuthenticationError
    raise
  rescue Phish::BaseService::RateLimitError => e
    reschedule(attempt, checked_at, wait: HttpClient.retry_wait(e.retry_after))
  rescue Phish::BaseService::ServiceError => e
    Rails.logger.warn("[PhishScanCollect] #{service_name} scan #{scan_id} failed: #{e.message}")
    reschedule(attempt, checked_at)
  end

  private

  def reschedule(attempt, checked_at, wait: COLLECT_AFTER)
    return if attempt >= MAX_ATTEMPTS
    return if wait.from_now > checked_at + MAX_DELAY

    self.class.set(wait: wait).perform_later(**arguments.first.merge(attempt: attempt + 1, checked_at: checked_at))
  end
end
