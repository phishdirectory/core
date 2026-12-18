# frozen_string_literal: true

require "test_helper"

class AdminDomainStatusTest < ActionDispatch::IntegrationTest
  setup do
    sign_in(create_test_user(access_level: :admin))
    @domain = Phish::Domain.create!(domain: "gone.netlify.app")
  end

  test "the domain page says when a site was never checked" do
    get admin_domain_path(@domain)

    assert_response :success
    assert_includes response.body, "Not checked yet"
  end

  test "the domain page says when a site is down" do
    @domain.update_availability!(dns_resolvable: true, http_reachable: false)

    get admin_domain_path(@domain)

    assert_response :success
    assert_includes response.body, "Site status"
    assert_includes response.body, "Down"
  end
end
