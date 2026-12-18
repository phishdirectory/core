# frozen_string_literal: true

# Deactivates accounts that never verified their email address.
class CleanupUnverifiedAccountsJob < ApplicationJob
  queue_as QUEUE_MAINTENANCE

  EXPIRATION = 7.days

  def perform
    users = User.unverified.where(created_at: ...EXPIRATION.ago).where.not(status: :deactivated)

    count = users.find_each.count do |user|
      Rails.logger.info("[CleanupUnverifiedAccounts] Deactivating unverified user: #{user.id}")
      user.deactivate!
    end

    Rails.logger.info("[CleanupUnverifiedAccounts] Deactivated #{count} unverified accounts")
    count
  end
end
