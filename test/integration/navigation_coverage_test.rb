# frozen_string_literal: true

require "test_helper"

# A page that no sidebar links to is a page nobody finds. This test lists every
# index page of the dashboard and the admin panel from the routes, and fails
# when a sidebar does not link to one.
class NavigationCoverageTest < ActionDispatch::IntegrationTest
  # Index pages that are reached another way, on purpose.
  NOT_IN_A_SIDEBAR = {
    "admin/quick_search" => "the Cmd-K palette calls it",
    "admin/service_keys" => "a page of one service, linked from it",
    "admin/service_webhooks" => "a page of one service, linked from it"
  }.freeze

  setup do
    sign_in(create_test_user(access_level: :admin))
  end

  test "every dashboard and admin index page is in a sidebar" do
    linked = [ dashboard_root_path, admin_root_path ].flat_map do |page|
      get page
      assert_response :success
      css_select("aside a[href]").map { |a| a["href"] }
    end

    index_pages.each do |controller, path|
      next if NOT_IN_A_SIDEBAR.key?(controller)

      assert_includes linked, path, "no sidebar links to #{path} (#{controller}#index)"
    end
  end

  private

  def index_pages
    Rails.application.routes.routes.filter_map do |route|
      controller = route.defaults[:controller].to_s
      next unless route.verb == "GET" && route.defaults[:action] == "index"
      next unless controller.start_with?("admin/", "dashboard/")
      next if route.required_parts.any?

      [ controller, route.path.spec.to_s.delete_suffix("(.:format)") ]
    end
  end
end
