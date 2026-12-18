# frozen_string_literal: true

module Phish
  # Turns the answers of several vendors into one verdict. Every kind uses it.
  #
  # Phase 1: an authoritative source (a curated list) that reports phishing
  # with confidence >= 0.9 decides alone, unless another vendor contradicts it.
  #
  # Phase 2: a weighted vote. Answers below min_confidence are ignored. Each
  # answer adds confidence * weight to its side, and both sides are divided by
  # the total weight. The larger side wins when it reaches min_confidence;
  # otherwise the record is suspicious. No usable answer at all is unknown.
  #
  # Weights and the threshold come from the `scoring` credentials:
  #   scoring:
  #     min_confidence: 0.3
  #     default_weight: 1.0
  #     weights:
  #       virustotal: 1.2
  class Scoring
    AUTHORITATIVE_SOURCES = %w[fish_fish sinking_yachts].freeze
    AUTHORITATIVE_CONFIDENCE = 0.9
    DEFAULT_MIN_CONFIDENCE = 0.3
    DEFAULT_WEIGHT = 1.0

    def initialize(config = Rails.application.credentials.scoring || {})
      @config = config
    end

    # results: vendor answers, each with :service, :verdict and :confidence.
    # context: details to keep on the outcome (the checked value, failures).
    # Returns { verdict:, confidence:, details: }.
    def score(results, **context)
      if results.empty?
        failed = context[:failed_services] || []
        # "Every source broke" is a failed check, not a finding.
        return unknown(context.merge(all_services_failed: true), "All #{failed.size} service(s) failed") if failed.any?

        return unknown(context, "No services returned results")
      end

      authoritative_outcome(results, context) || weighted_outcome(results, context)
    end

    private

    def authoritative_outcome(results, context)
      hit = authoritative_hit(results)
      return unless hit

      outcome(hit[:verdict], hit[:confidence], context.merge(
        service_results: results.map { |result| summary(result) },
        services_checked: results.size,
        authoritative_source: hit[:service],
        reason: "Authoritative source detection"
      ))
    end

    # Both curated lists report a fixed high confidence from a long-lived
    # cache, so one stale entry must not overrule every other vendor. The
    # override needs a second authoritative source or no contradiction.
    def authoritative_hit(results)
      hits = results.select do |result|
        AUTHORITATIVE_SOURCES.include?(result[:service]) &&
          result[:verdict] == "phishing" &&
          result[:confidence].to_f >= AUTHORITATIVE_CONFIDENCE
      end
      return if hits.empty?
      return hits.first if hits.size > 1

      contradicted = results.any? do |result|
        result[:verdict] == "clean" &&
          result[:confidence].to_f >= min_confidence &&
          !AUTHORITATIVE_SOURCES.include?(result[:service])
      end
      hits.first unless contradicted
    end

    def weighted_outcome(results, context)
      counted = results.select { |result| result[:confidence] && result[:confidence] >= min_confidence }
      service_results = counted.map { |result| summary(result) }

      total_weight = counted.sum { |result| weight(result[:service]) }
      if total_weight.zero?
        return unknown(context.merge(service_results: service_results),
                       "No service met the #{min_confidence} confidence threshold")
      end

      phishing = side_score(counted, "phishing") / total_weight
      clean = side_score(counted, "clean") / total_weight

      verdict, confidence =
        if phishing > clean && phishing >= min_confidence
          [ "phishing", phishing ]
        elsif clean > phishing && clean >= min_confidence
          [ "clean", clean ]
        else
          [ "suspicious", [ phishing, clean ].max ]
        end

      outcome(verdict, confidence.round(2), context.merge(
        service_results: service_results,
        services_checked: results.size,
        phishing_score: phishing.round(2),
        clean_score: clean.round(2)
      ))
    end

    def side_score(results, verdict)
      results.select { |result| result[:verdict] == verdict }
             .sum { |result| result[:confidence] * weight(result[:service]) }
    end

    def summary(result)
      { service: result[:service], verdict: result[:verdict], confidence: result[:confidence] }
    end

    def unknown(context, reason)
      outcome("unknown", 0.0, context.merge(services_checked: 0, reason: reason))
    end

    def outcome(verdict, confidence, details)
      { verdict: verdict, confidence: confidence, details: details }
    end

    def weight(service_name)
      (@config[:weights] || {})[service_name.to_sym] || @config[:default_weight] || DEFAULT_WEIGHT
    end

    def min_confidence
      @config[:min_confidence] || DEFAULT_MIN_CONFIDENCE
    end
  end
end
