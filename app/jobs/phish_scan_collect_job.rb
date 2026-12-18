# frozen_string_literal: true

# Reads a scan that a vendor left pending during a check, and scores its answer
# together with the answers that check stored.
#
# Cloudflare's URL Scanner took around 142 seconds to make a report readable
# when measured against the live API, and stops answering 409 for that URL well
# before then. A later check therefore submits a fresh scan rather than finding
# the finished one, so this job is the only way that verdict arrives.
class PhishScanCollectJob < ApplicationJob
  queue_as QUEUE_LOW_PRIORITY

  # Anything shorter than the 142 seconds above mostly reschedules itself.
  COLLECT_AFTER = 3.minutes

  # A scan that is not ready yet is rescheduled rather than retried, so the
  # wait grows without holding a worker.
  MAX_ATTEMPTS = 3

  retry_on Phish::BaseService::RateLimitError, wait: :polynomially_longer, attempts: 3

  # A missing key needs a person, not another attempt.
  discard_on Phish::BaseService::AuthenticationError
  discard_on Phish::ServiceFactory::UnknownService

  def perform(record_type:, record_id:, service_name:, scan_id:, attempt: 1)
    record = Phish::Observable.kind(record_type).find_by(id: record_id)
    return unless record
    return if record.recheck!(service_name, scan_id: scan_id)
    return if attempt >= MAX_ATTEMPTS

    self.class.set(wait: COLLECT_AFTER).perform_later(
      record_type: record_type, record_id: record_id, service_name: service_name,
      scan_id: scan_id, attempt: attempt + 1
    )
  end
end
