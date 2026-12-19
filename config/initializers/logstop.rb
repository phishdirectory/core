# frozen_string_literal: true

# Logstop filters emails, phone numbers, card numbers, SSNs and passwords in
# URLs by default. The scrubber below adds this application's own secrets.
# The key patterns come from the models that generate the keys, so a change
# to a key format cannot leave the logs unfiltered.
Rails.application.configure do
  config.after_initialize do
    user_api_key = UserApiKey::PLAINTEXT_PATTERN
    service_key = Service::Key::PLAINTEXT_PATTERN
    webhook_secret = Service::Webhook::SECRET_PATTERN
    # Magic link, confirmation and password reset tokens travel in the URL
    # path, which Rails logs on every request.
    emailed_token_path = %r{(/auth/(?:magic_link|confirm|password/reset)/)(?!resend\b)[A-Za-z0-9_-]+}
    public_case_path = Report::Case::PUBLIC_PATH

    scrubber = lambda do |msg|
      msg
        .gsub(user_api_key, "[FILTERED_USER_API_KEY]")
        .gsub(service_key, "[FILTERED_API_KEY]")
        .gsub(webhook_secret, "[FILTERED_SECRET]")
        .gsub(/Bearer\s+[a-zA-Z0-9\-_\.]+/i, "Bearer [FILTERED]")
        .gsub(emailed_token_path, '\\1[FILTERED]')
        .gsub(public_case_path, '\\1[FILTERED]')
    end

    Logstop.guard(Rails.logger, ip: true, scrubber: scrubber)
  end
end
