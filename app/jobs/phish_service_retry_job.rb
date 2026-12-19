# frozen_string_literal: true

# Asks one vendor again after it was rate limited during a check, and scores
# its answer together with the answers that check stored.
class PhishServiceRetryJob < ApplicationJob
  queue_as QUEUE_LOW_PRIORITY
  queue_with_priority LOW_PRIORITY

  # The longest a check waits to ask a rate-limited vendor again. A longer
  # wait gets no retry: the next check asks the vendor anyway.
  MAX_WAIT = 1.hour

  retry_on Phish::BaseService::RateLimitError, wait: :polynomially_longer, attempts: 3

  # A missing key needs a person, not another attempt.
  discard_on Phish::BaseService::AuthenticationError
  discard_on Phish::ServiceFactory::UnknownService

  def perform(record_type:, record_id:, service_name:)
    record = Phish::Observable.kind(record_type).find_by(id: record_id)
    record&.recheck!(service_name)
  end
end
