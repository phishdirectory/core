# frozen_string_literal: true

# Job to check domain availability (DNS resolution and HTTP reachability)
# Can process a single domain by ID or batch process domains that need checking
#
# Single domain mode:
#   DomainAvailabilityCheckJob.perform_later(domain_id)
#
# Batch mode (scheduled):
#   DomainAvailabilityCheckJob.perform_later
#
class DomainAvailabilityCheckJob < ApplicationJob
  queue_as QUEUE_MAINTENANCE

  # Configuration
  BATCH_SIZE = 100
  CHECK_THRESHOLD = 1.hour
  # Domains nobody looked up lately are still rechecked, oldest check first,
  # so a site that went down after its last lookup stops counting as active.
  LONG_CHECK_THRESHOLD = 1.day
  DNS_TIMEOUT = 5
  HTTP_TIMEOUT = 10

  def perform(domain_id = nil)
    if domain_id
      check_single_domain(domain_id)
    else
      check_batch_of_domains
    end
  end

  private

  def check_single_domain(domain_id)
    domain = Phish::Domain.find_by(id: domain_id)
    return unless domain

    result = Domain::AvailabilityService.check(
      domain.domain,
      dns_timeout: DNS_TIMEOUT,
      http_timeout: HTTP_TIMEOUT
    )

    domain.update_availability!(
      dns_resolvable: result[:dns][:resolvable],
      http_reachable: result[:http][:reachable]
    )

    Rails.logger.info(
      "[DomainAvailability] Checked #{domain.domain}: " \
      "DNS=#{result[:dns][:resolvable]}, HTTP=#{result[:http][:reachable]}"
    )
  end

  def check_batch_of_domains
    # Prioritize recently seen domains that need availability checks
    recently_seen = Phish::Domain
      .seen_recently(7.days)
      .needs_availability_check(CHECK_THRESHOLD)
      .order(last_seen_at: :desc)
      .limit(BATCH_SIZE)
      .pluck(:id)

    # Also check domains that were recently added but never checked
    unchecked = Phish::Domain
      .where(availability_checked_at: nil)
      .order(created_at: :desc)
      .limit(BATCH_SIZE)
      .pluck(:id)

    long_unchecked = Phish::Domain
      .where(availability_checked_at: ...LONG_CHECK_THRESHOLD.ago)
      .order(:availability_checked_at)
      .limit(BATCH_SIZE)
      .pluck(:id)

    # A domain can match more than one query. Deduplicate so it is only
    # enqueued once.
    domain_ids = (recently_seen + unchecked + long_unchecked).uniq

    Rails.logger.info(
      "[DomainAvailability] Found #{recently_seen.size} recently seen, #{unchecked.size} unchecked and " \
      "#{long_unchecked.size} long unchecked domains, #{domain_ids.size} to check"
    )

    # One job per domain spreads the load. They run in the second worker, at
    # the checks' priority: a batch of up to 300, each with a 15-second
    # timeout, would otherwise hold the first worker ahead of every check.
    domain_ids.each do |domain_id|
      DomainAvailabilityCheckJob.set(queue: QUEUE_LOW_PRIORITY, priority: CHECK_PRIORITY).perform_later(domain_id)
    end
  end
end
