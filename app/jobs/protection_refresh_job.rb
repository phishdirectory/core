# frozen_string_literal: true

# Queues a check of every record that a protection covers, or covered before
# an edit, so the verdict changes at once. Phish::Protection queues this job
# after it commits, so the lookup does not hold up the request that added the
# protection.
#
# perform_later and not enqueue_once: a check that ran a moment ago still
# holds the enqueue_once key, and this change must not wait for it.
class ProtectionRefreshJob < ApplicationJob
  queue_as QUEUE_DEFAULT
  queue_with_priority CHECK_PRIORITY

  # targets: pairs of [protectable_type, protectable_value].
  def perform(targets)
    records = targets.uniq.flat_map { |type, value| covered_records(type, value) }
    records.uniq.each { |record| PhishCheckJob.perform_later(record.class.kind, record.id) }
  end

  private

  # The record of the value and, for a URL, the shortened URLs that lead to it.
  # A stored value is normalized, so an exact match finds it with the index.
  # The lower case form also finds rows stored before normalization kept case.
  def covered_records(type, value)
    model = type.safe_constantize if Phish::Protection::PROTECTABLE_TYPES.include?(type)
    return [] unless model && value.present?

    values = [ value, value.downcase ].uniq
    records = model.where(model.observed_attribute => values).to_a
    records += Phish::Url.where(expanded_url: values).to_a if model == Phish::Url
    records
  end
end
