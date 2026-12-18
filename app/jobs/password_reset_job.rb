# frozen_string_literal: true

# Nothing enqueues this any more: mail goes out with deliver_later. Kept so
# jobs queued before the deploy still run.
class PasswordResetJob < ApplicationJob
  queue_as QUEUE_EMAILS

  def perform(user, token)
    UserMailer.with(user: user, token: token).password_reset.deliver_now
  end
end
