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
end
