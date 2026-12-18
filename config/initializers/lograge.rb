# frozen_string_literal: true

# One structured log line per request: JSON in production for log
# aggregation, key-value elsewhere.

Rails.application.configure do
  config.lograge.enabled = true

  if Rails.env.production?
    config.lograge.formatter = Lograge::Formatters::Json.new
  end

  # Lograge adds the custom payload only to the controllers under these
  # classes. The API controllers descend from ActionController::API, so with
  # the default (ActionController::Base alone) their lines had no user.
  config.lograge.base_controller_class = %w[ActionController::Base ActionController::API]

  # The API controllers keep current_user and current_service protected, so
  # they are read with send rather than try, which sees public methods only.
  config.lograge.custom_payload do |controller|
    reader = ->(name) { controller.send(name) if controller.respond_to?(name, true) }

    {
      request_id: controller.request.request_id,
      user_id: reader.call(:current_user)&.id,
      service_id: reader.call(:current_service)&.id,
      ip: controller.request.remote_ip,
      host: controller.request.host,
      user_agent: controller.request.user_agent
    }.compact
  end

  config.lograge.ignore_actions = [
    "OkComputer::OkComputerController#index",
    "OkComputer::OkComputerController#show"
  ]
end
