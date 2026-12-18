# frozen_string_literal: true

# Named 00_ so it loads before the initializers that read it (sentry.rb).
module PhishDirectory
  # The deploy sets RELEASE_VERSION. Every place that reports the app version
  # (health checks, the admin dashboard, outbound User-Agent strings) reads it
  # from here.
  RELEASE = ENV["RELEASE_VERSION"].presence
  VERSION = RELEASE || "development"
  # The production image has no git, so there this is "dev".
  GIT_SHA = `git rev-parse --short HEAD 2>/dev/null`.strip.presence || "dev"
  USER_AGENT = "@phishdirectory/core/#{VERSION} (https://phish.directory)"
end
