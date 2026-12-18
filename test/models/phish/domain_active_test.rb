# frozen_string_literal: true

require "test_helper"

class Phish::DomainActiveTest < ActiveSupport::TestCase
  setup do
    @domain = Phish::Domain.create!(domain: "active-status.example.com")
  end

  test "a domain that was never checked has no active status" do
    assert_nil @domain.active
  end

  test "a domain that resolved and answered is active" do
    @domain.update_availability!(dns_resolvable: true, http_reachable: true)

    assert_equal true, @domain.active
  end

  test "a domain whose records are gone is not active" do
    @domain.update_availability!(dns_resolvable: false, http_reachable: false)

    assert_equal false, @domain.active
  end

  test "a domain that resolves but has no site is not active" do
    @domain.update_availability!(dns_resolvable: true, http_reachable: false)

    assert_equal false, @domain.active
  end

  test "an inactive domain keeps its verdict" do
    @domain.record_trusted_verdict!(classification: "phishing", confidence: 1.0, source: "test")
    @domain.update_availability!(dns_resolvable: false, http_reachable: false)

    assert_equal "phishing", @domain.reload.classification
    assert_equal false, @domain.as_api_json[:active]
  end
end
