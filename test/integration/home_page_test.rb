# frozen_string_literal: true

require "test_helper"

class HomePageTest < ActionDispatch::IntegrationTest
  test "a signed-out visitor sees the home page" do
    get root_path

    assert_response :success
    assert_select "a[href=?]", signup_path
  end

  test "a signed-in user sees the home page, with a link to the dashboard" do
    sign_in(create_test_user)

    get root_path

    assert_response :success
    assert_select "a[href=?]", dashboard_root_path, text: "Dashboard"
  end

  test "the home page links to the xarf report tool" do
    get root_path

    assert_select "nav a[href=?]", xarf_path, text: "Report abuse"
  end

  test "the dashboard sidebar links to the xarf report tool" do
    sign_in(create_test_user)

    get dashboard_root_path

    assert_select "aside a[href=?]", xarf_path, text: "Report abuse"
  end

  test "the home page names every feed a web check asks" do
    get root_path

    names = Phish::AggregatorService::WEB_SERVICES.map { |name| Phish::ServiceFactory.display_name(name) }
    names.each { |name| assert_select "li", text: name }
    assert_match "goes to #{names.size} sources at once", response.body
  end

  test "the sample request sends JSON, so a copied curl works" do
    get root_path

    assert_match "curl -X POST", response.body
    assert_match '-H "Content-Type: application/json"', response.body
  end

  test "the home page reveals blocks only through the reveal controller" do
    get root_path

    assert_select "[data-controller=reveal] [data-reveal]"
    assert_select "[data-controller=reveal] [data-reveal-trigger]"
  end
end
