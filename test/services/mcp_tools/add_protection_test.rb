# frozen_string_literal: true

require "test_helper"

class McpTools::AddProtectionTest < ActiveSupport::TestCase
  setup do
    @admin = create_test_user(access_level: :admin)
  end

  def add(user: @admin, scopes: %w[check protections], **arguments)
    mcp_confirmed_call(McpTools::AddProtection, user: user, scopes: scopes, **{ value: "Example.ORG" }.merge(arguments))
  end

  test "is a write that is not destructive" do
    annotations = McpTools::AddProtection.annotations_value

    assert_not annotations.read_only_hint
    assert_not annotations.destructive_hint
  end

  test "asks first, then protects the domain with the admin as author and in the version" do
    question = McpTools::AddProtection.call(server_context: mcp_modern_context(@admin), value: "Example.ORG")
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert_includes message, "example.org"
    assert_not Phish::Protection.exists?

    result = add(reason: "A vendor flags it by mistake.")

    assert_not result.error?, mcp_text(result)
    protection = Phish::Protection.sole
    assert_equal({ protection_id: protection.public_id, value: "example.org", changed: true, not_changed: nil },
                 result.structured_content)
    assert_equal "Phish::Domain", protection.protectable_type
    assert_equal @admin, protection.protected_by
    assert_equal "A vendor flags it by mistake.", protection.reason
    assert_equal @admin.pd_id, protection.versions.last.whodunnit
    assert Phish::Domain.protection_for("example.org")
  end

  test "protects a URL, by detection or by kind" do
    result = add(value: "https://example.org/login")

    assert_not result.error?, mcp_text(result)
    assert_equal "Phish::Url", Phish::Protection.sole.protectable_type
  end

  test "an email or phone number cannot be protected" do
    [ { value: "someone@example.org" }, { value: "+14155550100" }, { value: "example.org", kind: "email" } ].each do |args|
      result = add(**args)
      assert result.error?, args.inspect
      assert_includes mcp_text(result), "domain or a URL", args.inspect
    end
    assert_not Phish::Protection.exists?
  end

  test "a value that is not valid is a tool error" do
    result = add(value: "not a domain")

    assert result.error?
    assert_not Phish::Protection.exists?
  end

  test "a value that is protected already gives the protection" do
    existing = Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: "example.org",
                                         protected_by: @admin)

    result = add

    assert result.error?
    assert_includes mcp_text(result), existing.public_id
  end

  test "a replayed answer after the change adds nothing" do
    question = McpTools::AddProtection.call(server_context: mcp_modern_context(@admin), value: "example.org")
    context = -> { mcp_modern_context(@admin, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }
    McpTools::AddProtection.call(server_context: context.call, value: "example.org")

    result = McpTools::AddProtection.call(server_context: context.call, value: "example.org")

    assert result.error?
    assert_equal 1, Phish::Protection.count
  end

  test "a replayed answer after another admin removed the protection adds nothing" do
    question = McpTools::AddProtection.call(server_context: mcp_modern_context(@admin), value: "example.org")
    context = -> { mcp_modern_context(@admin, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }
    McpTools::AddProtection.call(server_context: context.call, value: "example.org")
    Phish::Protection.sole.discard!

    result = McpTools::AddProtection.call(server_context: context.call, value: "example.org")

    assert_kind_of MCP::Server::InputRequiredResult, result, "the person must confirm again"
    assert_equal 0, Phish::Protection.kept.count
    assert_equal 1, Phish::Protection.with_discarded.count
  end

  test "the question cuts a long value" do
    value = "https://example.org/#{"a" * 2_000}"

    question = McpTools::AddProtection.call(server_context: mcp_modern_context(@admin), value: value)
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)

    assert_includes message, "Protect https://example.org/aaa"
    assert_operator message.length, :<, 200
  end

  test "a decline changes nothing" do
    result = add(answer: mcp_confirmation("decline"))

    assert_equal({ protection_id: nil, value: "example.org", changed: false, not_changed: "declined" },
                 result.structured_content)
    assert_not Phish::Protection.exists?
  end

  test "a client that cannot confirm gets the protections page" do
    result = mcp_call(McpTools::AddProtection, user: @admin, scopes: %w[check protections], value: "example.org")

    assert result.error?
    assert_includes mcp_text(result), "This client cannot ask you to confirm changes."
    assert_match %r{/admin/protections\.\z}, mcp_text(result)
  end

  test "the scope is missing" do
    result = add(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Protections"
  end

  test "the account level is too low" do
    result = add(user: create_test_user(access_level: :trusted))

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end
end
