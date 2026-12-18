# frozen_string_literal: true

require "test_helper"

# Logstop guards Rails.logger with the scrubber in config/initializers/logstop.rb.
class LogScrubbingTest < ActiveSupport::TestCase
  def scrub(message)
    Rails.logger.formatter.call("INFO", Time.current, nil, message)
  end

  test "service keys are scrubbed" do
    key = create_test_service.service_keys.create!.plaintext_key

    assert_no_match key, scrub("Authenticated with #{key}")
  end

  test "user keys are scrubbed" do
    key = create_test_user.user_api_keys.create!(name: "k").plaintext_key

    assert_no_match key, scrub("X-API-Key: #{key}")
  end

  test "emailed tokens in request paths are scrubbed" do
    token = SecureRandom.urlsafe_base64(32)

    assert_no_match token, scrub(%(Started GET "/auth/magic_link/#{token}" for 1.2.3.4))
    assert_no_match token, scrub(%(Started GET "/auth/password/reset/#{token}"))
  end

  test "public case tokens in request paths are scrubbed" do
    token = Report::Case.generate_public_token

    line = scrub(%(Started GET "/case/#{token}" for 1.2.3.4))

    assert_no_match token, line
    assert_includes line, "/case/[FILTERED]"
  end
end
