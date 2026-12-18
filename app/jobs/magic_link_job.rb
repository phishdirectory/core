# frozen_string_literal: true

# Nothing enqueues this any more: mail goes out with deliver_later. Kept so
# jobs queued before the deploy still run.
class MagicLinkJob < ApplicationJob
  queue_as QUEUE_EMAILS

  def perform(user, token)
    UserMailer.with(user: user, token: token).magic_link.deliver_now
  end
end
