# frozen_string_literal: true

require "test_helper"

class Phish::BulkObserveTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  test "validate normalizes the inputs, keeps the order and drops repeats" do
    result = Phish::BulkObserve.validate(Phish::Domain, [ "B.example.com", "a.example.com", "b.example.com" ])

    assert_equal %w[b.example.com a.example.com], result[:values]
    assert_empty result[:invalid]
  end

  test "validate lists the inputs that are not valid, as given" do
    result = Phish::BulkObserve.validate(Phish::Domain, [ "good.example.com", "not a domain" ])

    assert_equal [ "good.example.com" ], result[:values]
    assert_equal [ "not a domain" ], result[:invalid]
  end

  test "validate writes nothing" do
    assert_no_difference -> { Phish::Domain.count } do
      Phish::BulkObserve.validate(Phish::Domain, [ "new.example.com" ])
    end
  end

  test "observe creates the missing records and returns them in input order" do
    existing = Phish::Domain.create!(domain: "old.example.com")

    records = Phish::BulkObserve.observe(Phish::Domain, %w[new.example.com old.example.com])

    assert_equal %w[new.example.com old.example.com], records.map(&:domain)
    assert_equal existing, records.last
    assert_equal 1, Phish::Domain.where(domain: "new.example.com").count
  end

  test "observe sets last_seen_at" do
    record = Phish::Domain.create!(domain: "seen.example.com", last_seen_at: 1.week.ago)

    Phish::BulkObserve.observe(Phish::Domain, [ "seen.example.com" ])

    assert_in_delta Time.current, record.reload.last_seen_at, 5.seconds
  end

  test "observe queues a check for a stale record only" do
    Phish::Domain.create!(domain: "fresh.example.com", last_checked_at: 1.minute.ago)

    assert_enqueued_jobs 1, only: PhishCheckJob do
      Phish::BulkObserve.observe(Phish::Domain, %w[fresh.example.com stale.example.com])
    end
  end

  test "observe works for every kind" do
    {
      Phish::Url => "https://example.com/login",
      Phish::Email => "someone@example.com",
      Phish::PhoneNumber => "+14155550100"
    }.each do |model, value|
      records = Phish::BulkObserve.observe(model, [ model.normalize(value) ])

      assert_equal [ model.normalize(value) ], records.map(&:observed_value), model.name
    end
  end
end
