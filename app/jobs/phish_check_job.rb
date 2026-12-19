# frozen_string_literal: true

# Checks one domain, URL, email or phone number against its vendors.
# kind is a key of Phish::Observable.kinds.
class PhishCheckJob < ApplicationJob
  queue_as QUEUE_DEFAULT
  queue_with_priority CHECK_PRIORITY

  discard_on ActiveRecord::RecordNotFound

  def perform(kind, id)
    Phish::Observable.kind(kind).find(id).check!
  end
end
