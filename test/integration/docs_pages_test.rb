# frozen_string_literal: true

require "test_helper"

# A docs page is any template in app/views/docs, and the sidebar is the only
# way a reader finds it. These tests keep the two in step: every link in the
# sidebar must open, and every page must have a link.
class DocsPagesTest < ActionDispatch::IntegrationTest
  # Pages that no sidebar link needs to reach.
  UNLINKED = %w[index].freeze

  def sidebar_paths
    get docs_path
    css_select("aside nav a[href^='/docs']").filter_map { |link| link["href"] }.reject { |href| href == "/docs/api" }.uniq
  end

  test "every docs page linked from the sidebar opens" do
    paths = sidebar_paths
    assert_operator paths.size, :>=, 10

    paths.each do |path|
      get path
      assert_response :success, "#{path} did not open"
    end
  end

  test "every docs template has a sidebar link" do
    linked = sidebar_paths.map { |path| path.delete_prefix("/docs/") }
    templates = Rails.root.glob("app/views/docs/*.html.erb").map { |file| file.basename.to_s.delete_suffix(".html.erb") }

    assert_empty templates - linked - UNLINKED, "these docs pages have no sidebar link"
  end

  test "the new pages say what they are about" do
    get docs_page_path(page: "webhooks")
    assert_select "h1", text: "Webhooks"
    assert_includes response.body, Service::Webhook::EVENTS.first

    get docs_page_path(page: "iok")
    assert_select "h1", text: "IOK detection"

    get docs_page_path(page: "xarf")
    assert_select "h1", text: "X-ARF report tool"
    assert_select "a[href=?]", xarf_path
  end

  test "the webhooks page lists every event the system can send" do
    get docs_page_path(page: "webhooks")

    Service::Webhook::EVENTS.each do |event|
      assert_includes response.body, event, "#{event} is missing from the webhooks docs"
    end
  end

  test "the oauth page lists the mcp scopes and says who gets them" do
    get docs_page_path(page: "oauth")

    assert_response :success
    table = css_select("#mcp-scopes").text
    McpTools::Scopes::NAMES.each { |name| assert_includes table, name }
    assert_includes response.body, "Only an MCP client can get these scopes"
  end
end
