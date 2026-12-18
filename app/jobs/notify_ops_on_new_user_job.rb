# frozen_string_literal: true

# Nothing enqueues this any more: mail goes out with deliver_later. Kept so
# jobs queued before the deploy still run.
class NotifyOpsOnNewUserJob < ApplicationJob
  queue_as QUEUE_DEFAULT

  def perform(user)
    OpsMailer.with(user: user).new_user_notification.deliver_now
  end
end
