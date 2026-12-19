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
    assert_includes McpTools::Server::INSTRUCTIONS, "retry_after_seconds"
  end

  test "the instructions say where feedback goes" do
    assert_includes McpTools::Server::INSTRUCTIONS, "pd_feedback"
    assert_includes McpTools::Server::INSTRUCTIONS, "phish.directory admins read"
  end

  test "tools/list gives the four check tools and pd_feedback" do
    assert_equal %w[pd_check pd_check_bulk pd_feedback pd_get_verdict pd_whois], tools_list[:tools].map { |tool| tool[:name] }.sort
  end

  test "skills/list gives check-suspicious-message, and its SKILL.md reads as a resource" do
    list = handle("skills/list")[:result]
    uri = "skill://check-suspicious-message/SKILL.md"

    assert_equal [ uri ], list[:skills].map { |skill| skill[:uri] }
    assert_equal "private", list[:cacheScope]
    text = handle("resources/read", uri: uri)[:result][:contents].first[:text]
    assert_includes text, "pd_check_bulk"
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

    %w[pd_check pd_check_bulk].each do |name|
      assert_equal({ readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
                   annotations[name].slice(:readOnlyHint, :destructiveHint, :idempotentHint, :openWorldHint), name)
    end
    assert_equal true, annotations["pd_get_verdict"][:readOnlyHint]
    assert_equal({ readOnlyHint: true, openWorldHint: true }, annotations["pd_whois"].slice(:readOnlyHint, :openWorldHint))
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

  test "serverInfo has the name, the icon and the description" do
    info = handle("initialize", protocolVersion: "2025-06-18", capabilities: {},
                                clientInfo: { name: "test", version: "1" })[:result][:serverInfo]

    assert_equal "phish-directory", info[:name]
    assert_equal McpTools::Server::DESCRIPTION, info[:description]
    assert_match(%r{/apple-touch-icon-180x180\.png\z}, info[:icons].first[:src])
  end

  test "a tool call runs as the user" do
    result = handle("tools/call", name: "pd_check", arguments: { value: "example.com", intent: "Test." })[:result]

    assert_not result[:isError]
    assert_equal "domain", result.dig(:structuredContent, :kind)
  end
end
