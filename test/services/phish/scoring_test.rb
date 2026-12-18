# frozen_string_literal: true

require "test_helper"

class Phish::ScoringTest < ActiveSupport::TestCase
  SCORING = { min_confidence: 0.3, default_weight: 1.0, weights: {} }.freeze

  def score(*answers)
    results = answers.map { |verdict, confidence| { service: "ipqualityscore", verdict: verdict, confidence: confidence } }
    Phish::Scoring.new(SCORING).score(results, email: "someone@example.com")
  end

  test "an invalid address, suspicious at no confidence, stays suspicious" do
    assert_equal({ verdict: "suspicious", confidence: 0.0 }, score([ "suspicious", 0.0 ]).slice(:verdict, :confidence))
  end

  test "a honeypot with a low fraud score, phishing at 0.2, is suspicious at 0.2" do
    assert_equal({ verdict: "suspicious", confidence: 0.2 }, score([ "phishing", 0.2 ]).slice(:verdict, :confidence))
  end

  test "a disposable address, suspicious at 0.5, is suspicious at 0.5" do
    outcome = score([ "suspicious", 0.5 ])

    assert_equal({ verdict: "suspicious", confidence: 0.5 }, outcome.slice(:verdict, :confidence))
    assert_equal 0.5, outcome[:details][:suspicious_score]
  end

  test "a weak clean answer alone is unknown" do
    assert_equal "unknown", score([ "clean", 0.1 ])[:verdict]
  end

  test "a weak warning is listed with the answers that were counted" do
    services = score([ "phishing", 0.2 ])[:details][:service_results].map { |result| result[:verdict] }

    assert_equal [ "phishing" ], services
  end

  def score_from(answers, config = SCORING)
    results = answers.map { |service, verdict, confidence| { service: service, verdict: verdict, confidence: confidence } }
    Phish::Scoring.new(config).score(results, domain: "example.com")
  end

  test "one weak phishing answer does not outweigh weak clean answers" do
    outcome = score_from([ [ "virustotal", "phishing", 0.1 ], [ "urlscan", "clean", 0.2 ], [ "pulsedive", "clean", 0.2 ] ])

    assert_equal "unknown", outcome[:verdict]
  end

  test "a confident clean answer does not beat a larger suspicious score" do
    outcome = score_from([ [ "urlscan", "suspicious", 0.8 ], [ "pulsedive", "clean", 0.7 ] ])

    assert_equal({ verdict: "suspicious", confidence: 0.4 }, outcome.slice(:verdict, :confidence))
  end

  test "a weak warning from a vendor weighted to zero has no say" do
    config = SCORING.merge(weights: { virustotal: 0.0 })
    outcome = score_from([ [ "virustotal", "phishing", 0.2 ] ], config)

    assert_equal({ verdict: "unknown", confidence: 0.0 }, outcome.slice(:verdict, :confidence))
  end

  test "a warning without a confidence is not a signal" do
    assert_equal "unknown", score_from([ [ "virustotal", "phishing", nil ] ])[:verdict]
  end

  # Radar's clean means its scanner found nothing, not that the site is known
  # good. Popular shared hosts, where phishing pages live, get its highest clean.
  test "a scanner that found nothing does not contradict an authoritative hit" do
    outcome = score_from([ [ "fish_fish", "phishing", 0.9 ], [ "cloudflare_radar", "clean", 0.8 ] ])

    assert_equal "phishing", outcome[:verdict]
    assert_equal "fish_fish", outcome[:details][:authoritative_source]
  end

  test "a clean answer from a list still contradicts an authoritative hit" do
    outcome = score_from([ [ "fish_fish", "phishing", 0.9 ], [ "virustotal", "clean", 0.8 ] ])

    assert_nil outcome[:details][:authoritative_source]
  end

  test "unknown and pending answers do not dilute the vote when min_confidence is 0" do
    config = SCORING.merge(min_confidence: 0.0)
    outcome = score_from([ [ "virustotal", "phishing", 0.95 ], [ "checkphish", "unknown", 0.0 ], [ "urlscan", "pending", 0.0 ] ], config)

    assert_equal({ verdict: "phishing", confidence: 0.95 }, outcome.slice(:verdict, :confidence))
    assert_equal %w[virustotal], outcome[:details][:service_results].map { |result| result[:service] }
  end

  test "only unknown answers stay unknown when min_confidence is 0" do
    outcome = score_from([ [ "iok", "unknown", 0.0 ] ], SCORING.merge(min_confidence: 0.0))

    assert_equal({ verdict: "unknown", confidence: 0.0 }, outcome.slice(:verdict, :confidence))
  end

  test "an unknown answer with a confidence is still not counted" do
    outcome = score_from([ [ "urldna", "unknown", 0.5 ] ])

    assert_equal({ verdict: "unknown", confidence: 0.0 }, outcome.slice(:verdict, :confidence))
    assert_empty outcome[:details][:service_results]
  end

  test "a min_confidence outside 0 to 1 falls back to the default" do
    [ 30, -1, "0.3", nil ].each do |threshold|
      outcome = score_from([ [ "virustotal", "phishing", 0.4 ] ], SCORING.merge(min_confidence: threshold))

      assert_equal({ verdict: "phishing", confidence: 0.4 }, outcome.slice(:verdict, :confidence), threshold.inspect)
    end
  end
end
