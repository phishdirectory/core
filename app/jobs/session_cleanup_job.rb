# frozen_string_literal: true

class SessionCleanupJob < ApplicationJob
  queue_as QUEUE_MAINTENANCE

  def perform
    counts = User::Session.clean_up!
    Rails.logger.info("[SessionCleanup] Cleaned up #{counts[:expired]} expired, #{counts[:old]} old sessions")
    counts
  end
end
