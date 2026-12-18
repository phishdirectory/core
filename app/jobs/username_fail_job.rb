# frozen_string_literal: true

# Nothing enqueues this any more: mail goes out with deliver_later. Kept so
# jobs queued before the deploy still run.
class UsernameFailJob < ApplicationJob
  queue_as QUEUE_DEFAULT

  def perform(email:, desired_username:)
    OpsMailer.with(email: email, desired_username: desired_username).username_conflict.deliver_now
  end
end
