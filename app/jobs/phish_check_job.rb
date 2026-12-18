# frozen_string_literal: true

# Checks one domain, URL, email or phone number against its vendors.
# kind is a key of Phish::Observable.kinds.
class PhishCheckJob < ApplicationJob
  queue_as QUEUE_DEFAULT

  retry_on Faraday::TimeoutError, wait: 30.seconds, attempts: 3
  retry_on Faraday::ConnectionFailed, wait: 1.minute, attempts: 3

  discard_on ActiveRecord::RecordNotFound

  def perform(kind, id)
    Phish::Observable.kind(kind).find(id).check!
  end
end
