# frozen_string_literal: true

# Nothing enqueues this any more: mail goes out with deliver_later. Kept so
# jobs queued before the deploy still run.
class WelcomeEmailJob < ApplicationJob
  queue_as QUEUE_EMAILS

  def perform(user)
    UserMailer.with(user: user).welcome.deliver_now
  end
end
