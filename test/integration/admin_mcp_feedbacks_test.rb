# frozen_string_literal: true

require "test_helper"

class AdminMcpFeedbacksTest < ActionDispatch::IntegrationTest
  setup do
    @admin = create_test_user(access_level: :admin)
    @reporter = create_test_user
  end

  def feedback(summary: "The verdict looks wrong.", category: "wrong_result", tool: "pd_check_value", **attrs)
    McpFeedback.create!({ user: @reporter, category: category, tool: tool, summary: summary }.merge(attrs))
  end

  def group_rows
    css_select("[data-fingerprint]")
  end

  def row_for(fingerprint)
    css_select("[data-fingerprint='#{fingerprint}']").first
  end

  test "a regular user is turned away" do
    sign_in(@reporter)

    get admin_mcp_feedbacks_path

    assert_redirected_to root_path
  end

  test "open reports are grouped by fingerprint with a count and the newest date" do
    first = feedback(created_at: 2.days.ago)
    feedback(summary: "the verdict LOOKS wrong", created_at: 1.hour.ago)
    other = feedback(category: "error", tool: "pd_get_whois", summary: "WHOIS failed.")
    sign_in(@admin)

    get admin_mcp_feedbacks_path

    assert_response :success
    assert_equal 2, group_rows.size
    assert_includes row_for(first.fingerprint).text, "2"
    assert_includes row_for(first.fingerprint).text, "the verdict LOOKS wrong", "the newest summary leads the group"
    assert_includes row_for(other.fingerprint).text, "WHOIS failed."
  end

  test "a group resolved while the page loads is left out and the page still renders" do
    gone = feedback(summary: "Gone by the time the rows load.")
    kept = feedback(category: "error", tool: "pd_get_whois", summary: "WHOIS failed.")
    race = Module.new do
      define_method(:newest_reports) do |fingerprints|
        McpFeedback.resolve_group!(gone.fingerprint, by: gone.user)
        super(fingerprints)
      end
    end
    Admin::McpFeedbacksController.prepend(race)
    sign_in(@admin)

    get admin_mcp_feedbacks_path

    assert_response :success
    assert_nil row_for(gone.fingerprint)
    assert row_for(kept.fingerprint)
  ensure
    race&.send(:remove_method, :newest_reports)
  end

  test "the counts cover open reports only" do
    resolved = feedback(resolved_at: 1.day.ago, resolved_by: @admin)
    feedback
    sign_in(@admin)

    get admin_mcp_feedbacks_path

    assert_equal 1, group_rows.size
    assert_select "[data-fingerprint='#{resolved.fingerprint}'] [data-count]", text: "1"
  end

  test "filters by tool and by category" do
    check = feedback(tool: "pd_check_value")
    whois = feedback(tool: "pd_get_whois", category: "error", summary: "WHOIS failed.")
    server = feedback(tool: nil, category: "missing_tool", summary: "A tool to list my checks.")
    sign_in(@admin)

    get admin_mcp_feedbacks_path(tool: "pd_get_whois")
    assert_equal [ whois.fingerprint ], group_rows.map { |row| row["data-fingerprint"] }

    get admin_mcp_feedbacks_path(category: "wrong_result")
    assert_equal [ check.fingerprint ], group_rows.map { |row| row["data-fingerprint"] }

    get admin_mcp_feedbacks_path(tool: Admin::McpFeedbacksController::WHOLE_SERVER)
    assert_equal [ server.fingerprint ], group_rows.map { |row| row["data-fingerprint"] }
  end

  test "an admin reads one report" do
    report = feedback(details: "It said clean.", intent: "The person asked why.", blocked: true)
    sign_in(@admin)

    get admin_mcp_feedback_path(report)

    assert_response :success
    assert_includes response.body, "It said clean."
    assert_includes response.body, "The person asked why."
    assert_includes response.body, @reporter.email
  end

  test "mark resolved closes every open report of the group, and only that group" do
    one = feedback
    two = feedback(summary: "The verdict, looks wrong!")
    other = feedback(tool: "pd_get_whois", summary: "WHOIS failed.")
    sign_in(@admin)

    post resolve_admin_mcp_feedbacks_path, params: { fingerprint: one.fingerprint }

    assert_redirected_to admin_mcp_feedbacks_path
    [ one, two ].each do |report|
      report.reload
      assert report.resolved?
      assert_equal @admin, report.resolved_by
    end
    assert_not other.reload.resolved?
  end

  test "a new report with the fingerprint of a resolved group opens the group again" do
    old = feedback
    sign_in(@admin)
    post resolve_admin_mcp_feedbacks_path, params: { fingerprint: old.fingerprint }

    get admin_mcp_feedbacks_path
    assert_empty group_rows

    feedback(summary: "The verdict looks wrong!")
    get admin_mcp_feedbacks_path

    assert_select "[data-fingerprint='#{old.fingerprint}'] [data-count]", text: "1"
    assert old.reload.resolved?
  end

  test "agent text is shown as plain text" do
    report = feedback(summary: "<script>alert(1)</script> **bold**",
                      details: "<img src=x onerror=alert(1)> [link](https://evil.example)",
                      intent: "<b>intent</b>")
    sign_in(@admin)

    get admin_mcp_feedbacks_path
    assert_not_includes response.body, "<script>alert(1)</script>"
    assert_includes response.body, "&lt;script&gt;alert(1)&lt;/script&gt; **bold**"

    get admin_mcp_feedback_path(report)
    assert_not_includes response.body, "<img src=x"
    assert_includes response.body, "&lt;img src=x onerror=alert(1)&gt; [link](https://evil.example)"
    assert_select "a[href='https://evil.example']", count: 0
    assert_not_includes response.body, "<b>intent</b>"
    assert_select "strong", text: "bold", count: 0
  end

  test "the admin navigation has the MCP feedback item" do
    sign_in(@admin)

    get admin_root_path

    assert_select "a[href=?]", admin_mcp_feedbacks_path
  end
end
