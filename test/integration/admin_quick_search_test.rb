# frozen_string_literal: true

require "test_helper"

class AdminQuickSearchTest < ActionDispatch::IntegrationTest
  setup do
    @admin = create_test_user(access_level: :admin)
    @domain = Phish::Domain.create!(domain: "needle-#{SecureRandom.hex(3)}.com",
                                    verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))
  end

  def results(query)
    get admin_quick_search_path(q: query), headers: { "Accept" => "application/json" }
    assert_response :success
    JSON.parse(response.body)["results"]
  end

  test "a non-admin cannot search" do
    sign_in(create_test_user)

    get admin_quick_search_path(q: "needle")

    assert_not response.successful?
  end

  test "a blank query returns nothing" do
    sign_in(@admin)

    assert_equal [], results("  ")
  end

  test "a public id prefix looks up that record" do
    sign_in(@admin)

    found = results(@domain.public_id)

    assert_equal [ @domain.domain ], found.map { |result| result["name"] }
    assert_equal admin_domain_path(@domain), found.first["url"]
    assert_equal "phishing", found.first["badge"]
    assert_equal "danger", found.first["tone"]
  end

  test "every searchable type is reachable by its model's own prefix" do
    sign_in(@admin)

    Admin::QuickSearchController::TYPES.each do |type|
      assert_equal type, Admin::QuickSearchController::TYPES_BY_PREFIX[type.model.public_id_prefix]
    end
  end

  test "a PDU id looks up the user" do
    sign_in(@admin)

    found = results(@admin.pd_id)

    assert_equal [ @admin.full_name ], found.map { |result| result["name"] }
  end

  test "a plain query searches every type" do
    sign_in(@admin)

    found = results("needle")

    assert_equal [ "Domains" ], found.map { |result| result["section"] }.uniq
  end

  test "LIKE wildcards in the query match literally" do
    sign_in(@admin)

    assert_equal [], results("%")
  end

  test "an unchecked record is badged unknown" do
    sign_in(@admin)
    domain = Phish::Domain.create!(domain: "unchecked-#{SecureRandom.hex(3)}.com")

    found = results(domain.domain)

    assert_equal "unchecked", found.first["subtitle"]
    assert_equal "unknown", found.first["badge"]
    assert_equal "neutral", found.first["tone"]
  end

  test "the number of queries does not grow with the number of results" do
    sign_in(@admin)
    results("needle")
    baseline = count_queries { results("needle") }

    6.times do
      Phish::Domain.create!(domain: "needle-#{SecureRandom.hex(3)}.com", verdict: Verdict.create!(classification: "clean"))
    end

    assert_operator count_queries { results("needle") }, :<=, baseline
  end

  def count_queries
    queries = 0
    subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") do |*, payload|
      queries += 1 unless payload[:name].in?([ "SCHEMA", "TRANSACTION" ])
    end
    yield
    queries
  ensure
    ActiveSupport::Notifications.unsubscribe(subscriber)
  end
end
