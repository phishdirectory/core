# frozen_string_literal: true

require "test_helper"

class McpTools::FeedbackTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user
    @application = Doorkeeper::Application.create!(name: "Claude", redirect_uri: "https://claude.ai/api/mcp/auth_callback",
                                                   confidential: false, dynamic: true, scopes: "check")
  end

  def report(user: @user, **arguments)
    McpTools::Feedback.call(server_context: { user: user, scopes: [ "check" ], application: @application },
                            **{ category: "wrong_result", summary: "The verdict looks wrong." }.merge(arguments))
  end

  test "stores a report with the user, the client and the intent" do
    result = report(tool: "pd_check_value", details: "It said clean.", blocked: true, intent: "The person asked why.")

    assert_not result.error?, mcp_text(result)
    feedback = McpFeedback.last
    assert_equal @user, feedback.user
    assert_equal @application, feedback.oauth_application
    assert_equal "wrong_result", feedback.category
    assert_equal "pd_check_value", feedback.tool
    assert_equal "The verdict looks wrong.", feedback.summary
    assert_equal "It said clean.", feedback.details
    assert feedback.blocked
    assert_equal "The person asked why.", feedback.intent
    assert_nil feedback.resolved_at

    assert_equal({ feedback_id: feedback.public_id, fingerprint: feedback.fingerprint, status: "open" },
                 result.structured_content)
    assert_equal "Recorded. Continue with the tools you have.", result.content.last[:text]
  end

  test "a report about the whole server has no tool" do
    result = report(category: "missing_tool", summary: "A tool to list my past checks.")

    assert_not result.error?, mcp_text(result)
    assert_nil McpFeedback.last.tool
  end

  test "cuts the summary, the details and the intent" do
    report(summary: "s" * 200, details: "d" * 3_000, intent: "i" * 700)

    feedback = McpFeedback.last
    assert_equal 120, feedback.summary.length
    assert_equal 2_000, feedback.details.length
    assert_equal 500, feedback.intent.length
  end

  test "the fingerprint is the first 8 hex characters of SHA-256 over category, tool and the plain summary" do
    report(tool: "pd_check_value", summary: "  The Verdict,  looks WRONG!! ")

    expected = Digest::SHA256.hexdigest("wrong_result|pd_check_value|the verdict looks wrong").first(8)
    assert_equal expected, McpFeedback.last.fingerprint
  end

  test "the same problem in other words of case and punctuation gets the same fingerprint" do
    first = report(tool: "pd_check_value", summary: "The verdict looks wrong.").structured_content[:fingerprint]
    second = report(tool: "pd_check_value", summary: "the verdict   LOOKS wrong").structured_content[:fingerprint]
    other = report(tool: "pd_get_whois", summary: "The verdict looks wrong.").structured_content[:fingerprint]

    assert_equal first, second
    assert_not_equal first, other
  end

  test "a person can send 50 reports a day, and the next one is a tool error" do
    50.times { McpFeedback.create!(user: @user, category: "other", summary: "Report") }

    result = report

    assert result.error?
    assert_nil result.structured_content
    assert_includes mcp_text(result), "50 reports a day"
    assert_equal 50, McpFeedback.where(user: @user).count
  end

  test "reports older than a day do not count against the limit" do
    50.times { McpFeedback.create!(user: @user, category: "other", summary: "Report", created_at: 25.hours.ago) }

    assert_not report.error?
  end

  test "another person's reports do not count against the limit" do
    other = create_test_user
    50.times { McpFeedback.create!(user: other, category: "other", summary: "Report") }

    assert_not report.error?
  end

  test "a tool name that the person cannot see is a tool error that lists the valid names" do
    result = report(tool: "pd_classify_review")

    assert result.error?
    McpTools.for(@user).map(&:name_value).each { |name| assert_includes mcp_text(result), name }
    assert_equal 0, McpFeedback.count
  end

  test "a staff tool that the person can see is a valid tool name" do
    staff_tool = Class.new(McpTools::BaseTool) do
      tool_name "pd_example_staff"
      description "Does a staff thing."
      requires_scope "cases"
      min_level :admin
    end
    admin = create_test_user(access_level: :admin)

    McpTools.stub(:all, McpTools.all + [ staff_tool ]) do
      Flipper.enable(McpTools::Scopes::STAFF_FLAG, admin)
      assert_not report(user: admin, tool: "pd_example_staff").error?
      assert report(user: @user, tool: "pd_example_staff").error?
    end
  end

  test "an unknown category is a tool error" do
    result = report(category: "praise")

    assert result.error?
    assert_includes mcp_text(result), "wrong_result"
  end

  test "a blank summary is a tool error" do
    assert report(summary: "  ").error?
  end

  test "the limit check and the insert run in one transaction under a per-user advisory lock" do
    # This proves the lock is held when the count is read. It cannot prove
    # that parallel calls are serialised: that needs real threads.
    held = nil
    original = McpFeedback.method(:limit_reached?)
    McpFeedback.stub(:limit_reached?, lambda { |user|
      held = McpFeedback.connection.select_value(
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()"
      ).to_i
      original.call(user)
    }) do
      assert_not report.error?
    end

    assert_equal 1, held
  end

  test "a summary of only punctuation is a tool error" do
    result = report(summary: "???")

    assert result.error?
    assert_includes mcp_text(result), "letter"
    assert_equal 0, McpFeedback.count
  end

  test "missing_tool accepts the name of the tool that the agent wants" do
    result = report(category: "missing_tool", tool: "pd_list_checks", summary: "List my past checks.")

    assert_not result.error?, mcp_text(result)
    feedback = McpFeedback.last
    assert_nil feedback.tool
    assert_equal "Wants pd_list_checks: List my past checks.", feedback.summary
  end

  test "the tool argument says what to put there for each category" do
    description = McpTools::Feedback.input_schema_value.to_h.dig(:properties, :tool, :description)

    assert_includes description, "missing_tool"
  end

  test "pd_feedback is not read-only and not destructive" do
    annotations = McpTools::Feedback.annotations_value

    assert_equal false, annotations.read_only_hint
    assert_equal false, annotations.destructive_hint
  end
end
