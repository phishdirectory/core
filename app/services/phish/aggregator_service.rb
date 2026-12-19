# frozen_string_literal: true

module Phish
  # Asks every vendor that understands a kind about one value and scores the
  # answers into a single verdict. A failing vendor never stops the others.
  class AggregatorService
    WEB_SERVICES = %i[
      walshy
      google_safe_browsing
      virustotal
      fish_fish
      sinking_yachts
      openphish
      ipqualityscore
      checkphish
      iok
      cloudflare_radar
    ].freeze

    # ServiceFactory names more vendors. The ones left out are asked on demand.
    DEFAULT_SERVICES = {
      "domain" => WEB_SERVICES,
      "url" => WEB_SERVICES,
      "email" => %i[ipqualityscore],
      "phone_number" => %i[ipqualityscore]
    }.freeze

    # Slightly above the per-request timeout in BaseService, so one slow
    # vendor still gets its full allowance.
    OVERALL_TIMEOUT = 35

    # services: names or service objects. Without them each kind uses its
    # DEFAULT_SERVICES.
    def initialize(services: nil, scoring: Scoring.new, logger: Rails.logger)
      @services = services&.map { |service| resolve(service) }
      @scoring = scoring
      @logger = logger
    end

    # Checks value (normalized here) as a model's kind, for example
    # check(Phish::Domain, "example.com").
    def check(model, value)
      value = model.normalize(value)
      log("Checking #{model.kind}: #{value}")

      if (protection = model.protection_for(value))
        return protected_outcome(model, value, protection)
      end

      outcomes = call_services(services_for(model), model.vendor_check_method, value)
      results = outcomes.filter_map { |outcome| outcome[:result] }

      context = { model.kind.to_sym => value }
      rate_limited = outcomes.filter_map { |outcome| outcome[:rate_limited] }
      failed = outcomes.filter_map { |outcome| outcome[:failed] }
      context[:rate_limited_services] = rate_limited if rate_limited.any?
      context[:failed_services] = failed if failed.any?
      add_pending_scans(context, results)
      context[:attributes] = model.attributes_from_check(results)

      finish(@scoring.score(results, **context))
    end

    # Asks one vendor about value, for a recheck outside a full check.
    # Errors are raised, so the caller can retry later.
    def ask(model, value, service_name)
      resolve(service_name).public_send(model.vendor_check_method, model.normalize(value))
    end

    # Scores one vendor's late answer together with the answers stored from
    # the last check. Without an answer it asks the vendor first. Returns nil
    # when the vendor still has nothing to say.
    def recheck(model, value, service_name, previous_results:, answer: nil)
      value = model.normalize(value)
      if (protection = model.protection_for(value))
        return protected_outcome(model, value, protection)
      end

      result = answer || ask(model, value, service_name)
      return unless result

      results = previous_results.reject { |previous| previous[:service] == result[:service] } + [ result ]
      context = { model.kind.to_sym => value, retried_service: result[:service] }
      add_pending_scans(context, [ result ])
      context[:attributes] = model.attributes_from_check([ result ])

      finish(@scoring.score(results, **context))
    end

    # The outcome of a protected value, with no vendor asked.
    def protected_outcome(model, value, protection)
      log("#{model.kind} #{value} is protected, skipping checks")
      finish(
        verdict: "protected",
        confidence: 1.0,
        details: {
          model.kind.to_sym => value,
          services_checked: 0,
          reason: protection.reason || "#{model.kind.humanize} is on protected list",
          protected_by: protection.protected_by&.public_id,
          protected_at: protection.created_at.iso8601
        }
      )
    end

    private

    def services_for(model)
      @services || DEFAULT_SERVICES.fetch(model.kind).map { |name| resolve(name) }
    end

    def resolve(service)
      service.respond_to?(:service_name) ? service : ServiceFactory.build(service, logger: @logger)
    end

    # The calls are IO bound, so threads run them side by side and a check
    # takes as long as the slowest vendor, not the sum of them. All of them
    # share one deadline; a vendor still running then counts as failed.
    #
    # A thread does not hold a database connection for its whole call. Each
    # query checks one out and hands it back, so a vendor that waits 30
    # seconds on HTTP holds no connection. Ten vendors on three job threads
    # once held 30 connections from a pool of 5, and checks failed with
    # "could not obtain a connection". The ensure returns anything a vendor
    # leased for good.
    def call_services(services, method, value)
      threads = services.select { |service| service.respond_to?(method) }.to_h do |service|
        thread = Thread.new do
          call_one(service, method, value)
        ensure
          ActiveRecord::Base.connection_handler.clear_active_connections!(:all)
        end
        [ service, thread ]
      end

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + OVERALL_TIMEOUT
      threads.map do |service, thread|
        remaining = [ deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC), 0 ].max
        thread.join(remaining)&.value || timed_out(service, thread)
      end
    end

    # A vendor that scans in a real browser can answer "pending" with a scan
    # id when the scan cannot finish inside OVERALL_TIMEOUT. The record hands
    # each one to PhishScanCollectJob, or the finished scan is never read.
    def add_pending_scans(context, results)
      pending = results.filter_map do |result|
        details = result[:details] || {}
        next unless details[:status] == "pending" && details[:scan_id].present?

        { service: result[:service], scan_id: details[:scan_id] }
      end
      context[:pending_scans] = pending if pending.any?
    end

    def timed_out(service, thread)
      thread.kill
      @logger.error("[aggregator] #{service.service_name} did not answer within #{OVERALL_TIMEOUT}s")
      { failed: { service: service.service_name, error: "Timeout", message: "No answer within #{OVERALL_TIMEOUT}s" } }
    end

    # Response parsing happens outside BaseService#with_error_handling, so a
    # vendor's unexpected JSON raises NoMethodError or TypeError. That must
    # cost only that vendor's answer.
    def call_one(service, method, value)
      result = service.public_send(method, value)
      result ? { result: result } : {}
    rescue BaseService::RateLimitError => e
      log("#{service.service_name} rate limited, retry after #{e.retry_after}s")
      { rate_limited: { service: service.service_name, retry_after: e.retry_after } }
    rescue StandardError => e
      @logger.error("[aggregator] #{service.service_name} failed: #{e.class}: #{e.message}")
      { failed: { service: service.service_name, error: e.class.name, message: e.message } }
    end

    def finish(outcome)
      { service: "aggregator", **outcome, checked_at: Time.current }
    end

    def log(message)
      @logger.info("[aggregator] #{message}")
    end
  end
end
