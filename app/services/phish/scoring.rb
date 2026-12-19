# frozen_string_literal: true

module Phish
  # Turns the answers of several vendors into one verdict. Every kind uses it.
  #
  # Phase 1: an authoritative source (a curated list) that reports phishing
  # with confidence >= 0.9 decides alone, unless another vendor contradicts it.
  #
  # Phase 2: a weighted vote of the answers at or above min_confidence. Each
  # answer adds confidence * weight to its side (phishing, suspicious or
  # clean), and every side is divided by the total weight. Phishing or clean
  # wins when it is the larger of the two and reaches min_confidence.
  # Otherwise the record is suspicious when anything reported a risk, with the
  # larger of the phishing and suspicious scores as its confidence. A
  # phishing or suspicious answer below min_confidence decides nothing on its
  # own, but when no confident answer outweighs it, it still makes the record
  # suspicious, at its own confidence. Many kinds have one vendor only, and a
  # weak warning from it is still a warning. No usable answer is unknown.
  #
  # Weights and the threshold come from the `scoring` credentials:
  #   scoring:
  #     min_confidence: 0.3
  #     default_weight: 1.0
  #     weights:
  #       virustotal: 1.2
  class Scoring
    AUTHORITATIVE_SOURCES = %w[fish_fish sinking_yachts].freeze
    RISK_VERDICTS = %w[phishing suspicious].freeze
    JUDGEMENTS = (RISK_VERDICTS + %w[clean]).freeze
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
        service_results: results.map { |result| summary(result, context) },
        services_checked: results.size,
        authoritative_source: hit[:service],
        reason: "Authoritative source detection"
      ))
    end

    # Both curated lists report a fixed high confidence from a long-lived
    # cache, so one stale entry must not overrule every other vendor. The
    # override needs a second authoritative source or no contradiction. A
    # vendor whose clean only means it found nothing cannot contradict.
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
          !AUTHORITATIVE_SOURCES.include?(result[:service]) &&
          !ServiceFactory.clean_means_no_finding?(result[:service])
      end
      hits.first unless contradicted
    end

    def weighted_outcome(results, context)
      counted = results.select { |result| confident?(result) }
      weak_risk = weak(results) { |verdict| RISK_VERDICTS.include?(verdict) }
      weak_clean = weak(results) { |verdict| verdict == "clean" }
      service_results = results.select { |result| counted.include?(result) || weak_risk.include?(result) }
                               .map { |result| summary(result, context) }

      total_weight = counted.sum { |result| weight(result[:service]) }
      if total_weight.zero? && weak_risk.empty?
        return unknown(context.merge(service_results: service_results),
                       "No service met the #{min_confidence} confidence threshold")
      end

      phishing, suspicious, clean = %w[phishing suspicious clean].map do |verdict|
        total_weight.zero? ? 0.0 : side_score(counted, verdict) / total_weight
      end

      risk = [ phishing, suspicious ].max
      verdict, confidence =
        if phishing > clean && phishing >= min_confidence
          [ "phishing", phishing ]
        elsif clean > risk && clean >= min_confidence
          [ "clean", clean ]
        elsif risk.positive?
          [ "suspicious", risk ]
        elsif weak_risk.any? && weighted_sum(weak_risk) >= weighted_sum(weak_clean)
          [ "suspicious", mean_confidence(weak_risk) ]
        end

      unless verdict
        return unknown(context.merge(service_results: service_results), "No service reported a decisive answer")
      end

      outcome(verdict, confidence.round(2), context.merge(
        service_results: service_results,
        services_checked: results.size,
        phishing_score: phishing.round(2),
        suspicious_score: suspicious.round(2),
        clean_score: clean.round(2)
      ))
    end

    # Only a judgement counts. An unknown or pending answer at 0.0 would
    # otherwise add its weight when min_confidence is 0.
    def confident?(result)
      JUDGEMENTS.include?(result[:verdict]) &&
        result[:confidence] && result[:confidence] >= min_confidence
    end

    # Answers below the confidence bar that still say something. A vendor
    # weighted to zero has no say, and an answer without a confidence is not
    # a signal.
    def weak(results)
      results.select do |result|
        !confident?(result) && result[:confidence].is_a?(Numeric) &&
          weight(result[:service]).positive? && yield(result[:verdict])
      end
    end

    def weighted_sum(results)
      results.sum { |result| result[:confidence] * weight(result[:service]) }
    end

    def mean_confidence(results)
      weighted_sum(results) / results.sum { |result| weight(result[:service]) }
    end

    def side_score(results, verdict)
      results.select { |result| result[:verdict] == verdict }
             .sum { |result| result[:confidence] * weight(result[:service]) }
    end

    # One entry of Verdict#sources. A result read back from a stored verdict
    # (a recheck) keeps the evidence link it was stored with.
    def summary(result, context)
      stored = result.slice(:reference, :url, :link_kind).compact
      link = stored.presence || EvidenceLink.for(
        service: result[:service], details: result[:details], domain: context[:domain], url: context[:url]
      )

      entry = { service: result[:service], verdict: result[:verdict], confidence: result[:confidence], **link.to_h }
      matches = iok_matches(result)
      matches.present? ? entry.merge(matched_indicators: matches) : entry
    end

    # The rules that the IOK service matched, so a verdict can say why
    # (McpTools::GetVerdict). The page snapshot is not kept. A result read
    # back from a stored verdict (a recheck) keeps the matches it was stored with.
    def iok_matches(result)
      return unless result[:service].to_s == "iok"
      return result[:matched_indicators] if result[:matched_indicators].present?

      result[:details][:matched_indicators] if result[:details].is_a?(Hash)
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

    # A threshold outside 0..1 (30 for 0.3, a string) would quietly make every
    # record unknown or raise in a job, so it falls back to the default.
    def min_confidence
      value = @config[:min_confidence]
      value.is_a?(Numeric) && value.between?(0, 1) ? value : DEFAULT_MIN_CONFIDENCE
    end
  end
end
