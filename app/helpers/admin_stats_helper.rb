# frozen_string_literal: true

# Cached counters for the admin index headers.
#
# Every admin index opened with three or four unfiltered COUNT(*) calls, run
# fresh on every page load, over tables the product exists to grow. On
# api_requests, the highest-write table in the app, that was four full counts
# per view.
#
# These numbers are glanceable context, not figures anyone reconciles, so a
# short cache is the right trade.
module AdminStatsHelper
  STATS_TTL = 1.minute

  # One grouped query instead of one COUNT per classification. `model` is a
  # record type with a verdict, or Verdict itself.
  def verdict_counts(model)
    cached_stat("#{model.name}/by_classification") do
      scope = model == Verdict ? model : model.joins(:verdict)
      scope.group("verdicts.classification").count
    end
  end

  # The phishing / suspicious / clean pills of an index header.
  def classification_counts(counts)
    %w[phishing suspicious clean].map do |classification|
      { label: classification, count: counts[classification].to_i, tone: verdict_tone(classification) }
    end
  end

  def total_count(model)
    cached_stat("#{model.name}/total") { model.count }
  end

  # The size of one named scope of `model`, such as needs_manual_review.
  def scope_count(model, scope)
    cached_stat("#{model.name}/#{scope}") { model.public_send(scope).count }
  end

  # Live protections by what they protect, in one grouped query.
  def protection_counts
    cached_stat("Phish::Protection/by_type") do
      Phish::Protection.kept.group(:protectable_type).count
    end
  end

  # api_requests only: grouped by response class in a single pass.
  def api_request_status_counts
    cached_stat("ApiRequest/by_status_class") do
      ApiRequest.group("response_code / 100").count.transform_keys(&:to_i)
    end
  end

  private

  def cached_stat(key, &block)
    Rails.cache.fetch("admin:stats:#{key}", expires_in: STATS_TTL, &block)
  end
end
