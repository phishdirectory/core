# frozen_string_literal: true

require "test_helper"

# The emails queue comes before the phish checks in the first worker of
# config/queue.yml, so a user who waits for a link does not wait behind them.
class MailQueueTest < ActiveSupport::TestCase
  test "every mailer delivers later on the emails queue" do
    Rails.application.eager_load!

    ApplicationMailer.descendants.each do |mailer|
      assert_equal ApplicationJob::QUEUE_EMAILS.to_s, mailer.deliver_later_queue_name.to_s, mailer.name
    end
  end
end
