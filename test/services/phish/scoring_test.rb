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
end
