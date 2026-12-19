require_relative "boot"

require "rails"
# Pick the frameworks you want:
require "active_model/railtie"
require "active_job/railtie"
require "active_record/railtie"
require "active_storage/engine"
require "action_controller/railtie"
require "action_mailer/railtie"
require "action_mailbox/engine"
require "action_text/engine"
require "action_view/railtie"
require "action_cable/engine"
require "sprockets/railtie" # Required for admin UIs (mission_control, flipper-ui, blazer)
# require "rails/test_unit/railtie"

# Require the gems listed in Gemfile, including any gems
# you've limited to :test, :development, or :production.
Bundler.require(*Rails.groups)

require_relative "client_ip"

module PhishDirectory
  class Application < Rails::Application
    # Initialize configuration defaults for originally generated Rails version.
    config.load_defaults 8.1

    # Please, add to the `ignore` list any other `lib` subdirectories that do
    # not contain `.rb` files, or that should not be reloaded or eager loaded.
    # Common ones are `templates`, `generators`, or `middleware`, for example.
    config.autoload_lib(ignore: %w[assets tasks])

    # The client address comes from config/client_ip.rb, not from
    # ActionDispatch::RemoteIp, which trusts every hop it is told to and reads
    # the client's own Client-IP header.
    config.middleware.swap ActionDispatch::RemoteIp, ClientIp

    # Never read the `Forwarded` header: Rack 3 reads it before
    # X-Forwarded-*, for the address, the host and the scheme, and nothing in
    # front of the app writes it, so only a client would.
    Rack::Request.forwarded_priority = [ :x_forwarded ]

    # Configuration for the application, engines, and railties goes here.
    #
    # These settings can be overridden in specific environments using the files
    # in config/environments, which are processed later.
    #
    # config.time_zone = "Central Time (US & Canada)"
    # config.eager_load_paths << Rails.root.join("extras")

    # Hybrid app: UI for admin/auth + API at /api/*
    # NOT api_only - we need sessions, cookies, flash for admin UI and auth
    # API controllers inherit from ActionController::API for lightweight responses
  end
end
