# frozen_string_literal: true

require "test_helper"

class NavigationHelperTest < ActionView::TestCase
  include ApplicationHelper

  attr_reader :current_user

  def sign_in_as(access_level)
    @current_user = create_test_user(access_level: access_level)
  end

  test "the palette can open every page in the admin sidebar" do
    sign_in_as(:admin)

    sidebar = admin_navigation.flat_map { |section| section[:items] }.map { |item| item[:path] }
    palette = command_palette_items.map { |item| item[:url] }

    assert_equal sidebar.sort, (sidebar & palette).sort
  end

  test "a regular user's palette has no admin or trusted entries" do
    sign_in_as(:user)

    assert_empty command_palette_items.select { |item| item[:role] }
    assert_not_includes command_palette_items.map { |item| item[:name] }, "Classifications"
  end

  test "a trusted user gets the classifications entry" do
    sign_in_as(:trusted)

    entry = command_palette_items.find { |item| item[:name] == "Classifications" }

    assert_equal :trusted, entry[:role]
    assert_equal :info, entry[:role_tone]
  end

  test "a user has connected apps in the developer section" do
    sign_in_as(:user)

    developer = user_navigation.find { |section| section[:title] == "Developer" }
    labels = developer[:items].map { |item| item[:label] }

    assert_equal labels.index("API keys") + 1, labels.index("Connected apps")
  end

  test "palette urls are unique" do
    sign_in_as(:admin)

    urls = command_palette_items.map { |item| item[:url] }

    assert_equal urls.uniq, urls
  end

  test "the four checks are told apart by their type param" do
    sign_in_as(:user)
    item = user_navigation.flat_map { |section| section[:items] }.find { |entry| entry[:label] == "Check URL" }
    stubs_controller = Struct.new(:controller_path).new("dashboard/checks")

    define_singleton_method(:controller_path) { stubs_controller.controller_path }
    define_singleton_method(:params) { { type: "url" } }
    assert nav_active?(item)

    define_singleton_method(:params) { { type: "domain" } }
    assert_not nav_active?(item)
  end
end
