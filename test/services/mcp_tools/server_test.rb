# frozen_string_literal: true

require "test_helper"

class McpTools::ServerTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user
    @server = McpTools::Server.build(user: @user, application: nil, scopes: [ "check" ])
  end

  def handle(method, params = {})
    @server.handle({ jsonrpc: "2.0", id: 1, method: method, params: params })
  end

  def tools_list
    handle("tools/list")[:result]
  end

  test "the instructions fit in the limit that clients read" do
    assert_operator McpTools::Server::INSTRUCTIONS.length, :<=, McpTools::Server::MAX_INSTRUCTIONS_LENGTH
  end

  test "the instructions start with when to use the server and name untrusted content" do
    assert_match(/\Aphish\.directory/, McpTools::Server::INSTRUCTIONS)
    assert_includes McpTools::Server::INSTRUCTIONS, "is this link safe"
    assert_includes McpTools::Server::INSTRUCTIONS, "untrusted_content"
    assert_includes McpTools::Server::INSTRUCTIONS, "IOK slug in a result is an identifier that another party chose"
    assert_includes McpTools::Server::INSTRUCTIONS, "retry_after_seconds"
  end

  test "the instructions say where feedback goes" do
    assert_includes McpTools::Server::INSTRUCTIONS, "pd_feedback"
    assert_includes McpTools::Server::INSTRUCTIONS, "phish.directory admins read"
  end

  test "tools/list gives the four check tools and pd_feedback" do
    assert_equal %w[pd_check_value pd_check_values pd_feedback pd_get_verdict pd_get_whois], tools_list[:tools].map { |tool| tool[:name] }.sort
  end

  test "skills/list gives check-suspicious-message, and its SKILL.md reads as a resource" do
    list = handle("skills/list")[:result]
    uri = "skill://check-suspicious-message/SKILL.md"

    assert_equal [ uri ], list[:skills].map { |skill| skill[:uri] }
    assert_equal "private", list[:cacheScope]
    text = handle("resources/read", uri: uri)[:result][:contents].first[:text]
    assert_includes text, "pd_check_values"
  end

  test "initialize declares the skills extension and prompts" do
    capabilities = handle("initialize", protocolVersion: "2025-06-18", capabilities: {},
                                        clientInfo: { name: "test", version: "1" })[:result][:capabilities]

    assert capabilities[:prompts]
    assert capabilities.dig(:extensions, MCP::Skill::EXTENSION_ID)
  end

  test "tools/list has private cache hints of five minutes" do
    result = tools_list

    assert_equal "private", result[:cacheScope]
    assert_equal 300_000, result[:ttlMs]
  end

  test "every tool takes an optional intent and has an output schema" do
    tools_list[:tools].each do |tool|
      assert tool.dig(:inputSchema, :properties, :intent), tool[:name]
      assert_not_includes Array(tool.dig(:inputSchema, :required)), "intent", tool[:name]
      assert tool[:outputSchema], tool[:name]
    end
  end

  test "the annotations follow the tool table" do
    annotations = tools_list[:tools].to_h { |tool| [ tool[:name], tool[:annotations] ] }

    %w[pd_check_value pd_check_values].each do |name|
      assert_equal({ readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
                   annotations[name].slice(:readOnlyHint, :destructiveHint, :idempotentHint, :openWorldHint), name)
    end
    assert_equal true, annotations["pd_get_verdict"][:readOnlyHint]
    assert_equal({ readOnlyHint: true, openWorldHint: true }, annotations["pd_get_whois"].slice(:readOnlyHint, :openWorldHint))
    assert_equal({ readOnlyHint: false, destructiveHint: false },
                 annotations["pd_feedback"].slice(:readOnlyHint, :destructiveHint))
  end

  test "the check tools carry no scope sentence" do
    tools_list[:tools].each do |tool|
      assert_no_match(/Needs the/, tool[:description], tool[:name])
    end
  end

  test "a tool outside check ends its description with the scope sentence" do
    tool = Class.new(McpTools::BaseTool) do
      tool_name "pd_example"
      description "Does a staff thing."
      requires_scope "cases"
      min_level :admin
    end

    assert_equal "Does a staff thing. Needs the Report cases scope.", tool.description
  end

  # service_verb_noun, so the names read the same way next to other servers.
  # pd_feedback keeps the standard name of a feedback tool.
  test "every tool name is pd_verb_noun and every tool has a title" do
    McpTools.all.each do |tool|
      next if tool.name_value == "pd_feedback"

      assert_match(/\Apd_[a-z]+(_[a-z]+)+\z/, tool.name_value)
      assert_predicate tool.title_value.to_s, :present?, tool.name_value
    end
  end

  test "serverInfo has the name, the icon and the description" do
    info = handle("initialize", protocolVersion: "2025-06-18", capabilities: {},
                                clientInfo: { name: "test", version: "1" })[:result][:serverInfo]

    assert_equal "phish-directory", info[:name]
    assert_equal McpTools::Server::DESCRIPTION, info[:description]
    assert_match(%r{/apple-touch-icon-180x180\.png\z}, info[:icons].first[:src])
  end

  test "a tool call runs as the user" do
    result = handle("tools/call", name: "pd_check_value", arguments: { value: "example.com", intent: "Test." })[:result]

    assert_not result[:isError]
    assert_equal "domain", result.dig(:structuredContent, :kind)
  end

  test "the review tools: annotations follow the tool table, and descriptions name the scope" do
    reviewer = create_test_user(access_level: :trusted)
    Flipper.enable(McpTools::Scopes::STAFF_FLAG, reviewer)
    @server = McpTools::Server.build(user: reviewer, application: nil, scopes: %w[check review])
    tools = tools_list[:tools].index_by { |tool| tool[:name] }
    hints = ->(name) { tools.fetch(name)[:annotations].slice(:readOnlyHint, :destructiveHint, :idempotentHint) }

    assert_equal({ readOnlyHint: true, destructiveHint: false, idempotentHint: true }, hints.call("pd_get_next_review"))
    assert_equal({ readOnlyHint: false, destructiveHint: false, idempotentHint: false }, hints.call("pd_classify_review"))
    # No tool and no page undoes a clean mark.
    assert_equal({ readOnlyHint: false, destructiveHint: true, idempotentHint: false }, hints.call("pd_mark_review_clean"))
    assert_equal({ readOnlyHint: false, destructiveHint: false, idempotentHint: true }, hints.call("pd_skip_review"))
    %w[pd_get_next_review pd_classify_review pd_mark_review_clean pd_skip_review].each do |name|
      assert tools.fetch(name)[:description].end_with?("Needs the Review queue scope."), name
    end
  end

  test "a user who calls a staff tool by name gets an unknown tool" do
    Flipper.enable(McpTools::Scopes::STAFF_FLAG, @user)

    error = handle("tools/call", name: "pd_get_next_review", arguments: {})[:error]

    assert_equal(-32_602, error[:code])
    assert_includes error[:message].to_s + error[:data].to_s, "pd_get_next_review"
  end
end
