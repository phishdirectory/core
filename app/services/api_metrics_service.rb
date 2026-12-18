# frozen_string_literal: true

# Counters sent to StatsD. Without a StatsD server the counts go to the debug
# log instead.
class ApiMetricsService
  class << self
    def record_phish_check(type:, verdict:, service: nil, cached: false)
      increment("phish.checks", tags: { type: type, verdict: verdict, cached: cached, service: service })
    end

    private

    def increment(metric, tags:)
      tags = tags.compact.transform_values(&:to_s)

      if defined?(StatsD)
        StatsD.increment(metric, tags: tags)
      else
        Rails.logger.debug("[Metrics] #{metric} +1 #{tags}")
      end
    rescue StandardError => e
      Rails.logger.warn("[ApiMetrics] Failed to increment metric: #{e.message}")
    end
  end
end
