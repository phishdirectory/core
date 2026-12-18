# frozen_string_literal: true

# Kept so jobs queued before the deploy still run. New checks use PhishCheckJob.
class PhishUrlCheckJob < PhishCheckJob
  def perform(url_id)
    super("url", url_id)
  end
end
