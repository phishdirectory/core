# frozen_string_literal: true

# Kept so jobs queued before the deploy still run. New checks use PhishCheckJob.
class PhishDomainCheckJob < PhishCheckJob
  def perform(domain_id)
    super("domain", domain_id)
  end
end
