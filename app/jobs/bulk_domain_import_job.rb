# frozen_string_literal: true

class BulkDomainImportJob < ApplicationJob
  queue_as QUEUE_LOW_PRIORITY

  def perform(domains, user_id)
    user = User.find(user_id)
    Rails.logger.info("[BulkDomainImport] Processing #{domains.size} domains for user #{user.pd_id}")

    imported = 0
    skipped = 0
    invalid = 0

    domains.each do |domain|
      unless Phish::Domain.valid_value?(Phish::Domain.normalize(domain))
        invalid += 1
        next
      end

      phish_domain = Phish::Domain.find_or_create_for(domain)
      phish_domain.touch_last_seen!

      if phish_domain.needs_check?(Phish::Domain::ACTIVE_QUERY_THRESHOLD) && phish_domain.enqueue_check
        imported += 1
      else
        skipped += 1
      end
    rescue ActiveRecord::RecordInvalid => e
      Rails.logger.warn("[BulkDomainImport] Invalid domain #{domain}: #{e.message}")
      invalid += 1
    end

    Rails.logger.info("[BulkDomainImport] Complete: #{imported} queued, #{skipped} skipped, #{invalid} invalid")

    { imported: imported, skipped: skipped, invalid: invalid }
  end
end
