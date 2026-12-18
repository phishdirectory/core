# frozen_string_literal: true

ActiveSupport.on_load(:action_mailer) do
  # Rails would put mail on the default queue, behind the phish checks, while
  # a user waits for a magic link.
  self.deliver_later_queue_name = :emails

  # Mail job arguments carry raw login, confirmation and reset tokens and email
  # addresses. ActiveJob logs job arguments on enqueue and on perform.
  ActionMailer::MailDeliveryJob.log_arguments = false
end
