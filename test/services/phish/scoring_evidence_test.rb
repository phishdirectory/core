# frozen_string_literal: true

require "test_helper"

class Phish::ScoringEvidenceTest < ActiveSupport::TestCase
  SCORING = { min_confidence: 0.3, default_weight: 1.0, weights: {} }.freeze

  def sources(results, **context)
    Phish::Scoring.new(SCORING).score(results, **context)[:details][:service_results].index_by { |source| source[:service] }
  end

  def answer(service, verdict: "phishing", confidence: 0.9, details: {})
    { service: service, verdict: verdict, confidence: confidence, details: details }
  end

  test "each source carries its evidence link" do
    found = sources([ answer("urlscan", details: { uuid: "scan-1" }), answer("virustotal") ], domain: "evil.com")

    assert_equal "https://urlscan.io/result/scan-1/", found["urlscan"][:url]
    assert_equal "exact", found["urlscan"][:link_kind]
    assert_equal "https://www.virustotal.com/gui/domain/evil.com", found["virustotal"][:url]
    assert_equal "lookup", found["virustotal"][:link_kind]
  end

  test "a source without a link has only service, verdict and confidence" do
    assert_equal({ service: "checkphish", verdict: "phishing", confidence: 0.9 },
                 sources([ answer("checkphish") ], domain: "evil.com")["checkphish"])
  end

  test "the authoritative path carries links too" do
    found = sources([ answer("fish_fish", confidence: 0.99), answer("urlscan", confidence: 0.6, details: { uuid: "scan-2" }) ],
                    domain: "evil.com")

    assert_equal "https://urlscan.io/result/scan-2/", found["urlscan"][:url]
    assert_equal "https://api.fishfish.gg/v1/domains/evil.com", found["fish_fish"][:url]
  end

  test "a stored answer keeps the link it was stored with" do
    stored = { service: "urlscan", verdict: "phishing", confidence: 0.9, reference: "scan-3",
               url: "https://urlscan.io/result/scan-3/", link_kind: "exact" }

    assert_equal "https://urlscan.io/result/scan-3/", sources([ stored ], domain: "evil.com")["urlscan"][:url]
  end
end
