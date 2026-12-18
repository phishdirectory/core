# frozen_string_literal: true

module Report
  # Kept so mail jobs queued before the deploy still run. New mail uses
  # Report::TeamNotificationMailer, whose templates this class renders.
  class OpsMailer < TeamNotificationMailer
    self.mailer_name = TeamNotificationMailer.mailer_name
  end
end
