# frozen_string_literal: true

require "test_helper"

# How BaseTool turns an error in perform into a tool result.
class McpTools::BaseToolTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user
  end

  def tool_raising(error)
    Class.new(McpTools::BaseTool) do
      tool_name "test_raise"
      description "Raises."
      input_schema(properties: {})
      requires_scope "check"

      define_method(:perform) { |**| raise error }
    end
  end

  test "a ToolError gives its message to the agent and is not reported" do
    tool = tool_raising(McpTools::ToolError.new("Pass a value."))

    assert_no_error_reported do
      result = mcp_call(tool, user: @user)

      assert result.error?
      assert_equal "Pass a value.", mcp_text(result)
    end
  end

  test "an ArgumentError from a bug is an internal error, reported, and its message stays on the server" do
    tool = tool_raising(ArgumentError.new("wrong number of arguments (given 1, expected 2)"))

    result = nil
    assert_error_reported(ArgumentError) { result = mcp_call(tool, user: @user) }

    assert result.error?
    assert_equal McpTools::BaseTool::INTERNAL_ERROR, mcp_text(result)
  end

  # The output schema of a tool describes its success result. A strict
  # client checks structuredContent against it, also on an error.
  test "an error result has no structured content" do
    tool = tool_raising(McpTools::ToolError.new("Pass a value."))

    result = mcp_call(tool, user: @user)

    assert result.error?
    assert_nil result.structured_content
    assert_not result.to_h.key?(:structuredContent)
  end
end
