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

  test "the mcp page says how to connect, lists the tools, and says what is logged and how to revoke" do
    get docs_page_path(page: "mcp")

    assert_response :success
    assert_select "h1", text: "MCP server"
    assert_includes response.body, "https://phish.directory/mcp"
    assert_includes css_select("#logging").text, "50 reports a day"
    assert_includes response.body, "claude mcp add --transport http"
    assert_includes response.body, "custom connector"

    tools = css_select("#mcp-tools").text
    McpTools.all.each { |tool| assert_includes tools, tool.name_value }
    classify_row = css_select("#mcp-tools tr").find { |row| row.text.include?("pd_classify") }
    assert_includes classify_row.text, "Trusted"
    %w[pd_search_cases pd_add_protection pd_update_iok_indicator].each do |name|
      row = css_select("#mcp-tools tr").find { |tr| tr.text.include?(name) }
      assert_includes row.text, "Admin accounts", name
    end
    # The launch turns the server and the staff tools on for everyone: the
    # page names account levels only, never a flag.
    [ "staff tools on", "turn on staff tools", "We turn on staff tools", "account by account" ].each do |text|
      assert_not_includes response.body, text
    end
    assert_not_includes response.body, "not available yet"

    assert_includes response.body, "process-review-queue"
    confirmation = css_select("#confirmation").text
    assert_includes confirmation, "confirm"
    assert_includes confirmation, "form elicitation"
    assert_includes confirmation, "pd_skip_review"
    assert_includes confirmation, "refuses and changes nothing"
    assert_not_includes confirmation, "does not use the answer"
    {
      "pd_escalate_case" => "admin page of the case",
      "pd_add_protection" => "Protections page",
      "pd_update_iok_indicator" => "admin page of the indicator"
    }.each do |tool, page|
      assert_includes confirmation, tool
      assert_includes confirmation, page
    end
    assert_not_includes response.body, "come later"

    McpTools::Scopes::NAMES.each { |name| assert_includes css_select("#scopes").text, name }
    assert_select "a[href=?]", "#{docs_page_path(page: 'oauth')}#mcp-scopes"
    assert_includes css_select("#logging").text, "intent"
    assert_includes css_select("#logging").text, "pd_feedback"
    assert_select "#revoke a[href=?]", oauth_authorized_applications_path
    assert_includes response.body, "check-suspicious-message"
    assert_includes response.body, "triage-report-cases"
  end

  test "the oauth page links to the mcp page" do
    get docs_page_path(page: "oauth")

    assert_select "a[href=?]", docs_page_path(page: "mcp")
  end
end
