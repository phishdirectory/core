# frozen_string_literal: true

require "test_helper"

# config/solid_queue.yml gives the emails queue its own worker, so a user who
# waits for a link does not wait behind the phish checks.
class MailQueueTest < ActiveSupport::TestCase
  test "every mailer delivers later on the emails queue" do
    Rails.application.eager_load!

    ApplicationMailer.descendants.each do |mailer|
      assert_equal ApplicationJob::QUEUE_EMAILS.to_s, mailer.deliver_later_queue_name.to_s, mailer.name
    end
  end
end
