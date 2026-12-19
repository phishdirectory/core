# frozen_string_literal: true

require "test_helper"

class McpTools::MarkCleanTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user(access_level: :trusted)
    @item = Phish::Url.create!(url: "https://clean-#{SecureRandom.hex(3)}.example/a",
                               verdict: Verdict.create!(classification: "suspicious", confidence_score: 0.5))
  end

  def mark(user: @user, scopes: [ "check", "review" ], item_id: @item.public_id, **options)
    mcp_confirmed_call(McpTools::MarkClean, user: user, scopes: scopes, item_id: item_id, **options)
  end

  test "asks first, then marks the item clean with the reviewer as its author" do
    question = McpTools::MarkClean.call(server_context: mcp_modern_context(@user), item_id: @item.public_id)
    assert_kind_of MCP::Server::InputRequiredResult, question
    assert_includes question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message), @item.url
    assert_nil @item.reload.marked_clean_at

    result = mark

    assert_not result.error?, mcp_text(result)
    assert_equal({ item_id: @item.public_id, changed: true, not_changed: nil }, result.structured_content)
    @item.reload
    assert @item.marked_clean?
    assert_equal @user.id, @item.marked_clean_by_id
  end

  test "a decline changes nothing" do
    result = mark(answer: mcp_confirmation("decline"))

    assert_equal({ item_id: @item.public_id, changed: false, not_changed: "declined" }, result.structured_content)
    assert_not @item.reload.marked_clean?
  end

  test "a client that cannot confirm gets the page of the item" do
    result = mcp_call(McpTools::MarkClean, user: @user, scopes: [ "check", "review" ], item_id: @item.public_id)

    assert result.error?
    assert_includes mcp_text(result), "/dashboard/classifications/url/#{@item.public_id}"
    assert_not @item.reload.marked_clean?
  end

  test "the scope is missing" do
    result = mark(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Review queue"
  end

  test "the account level is too low" do
    result = mark(user: create_test_user)

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end

  test "an unknown item is not found" do
    result = mark(item_id: "url_doesnotexist")

    assert result.error?
    assert_includes mcp_text(result), "not found"
  end

  test "each guard of the model" do
    phishing = Phish::Domain.create!(domain: "phish-#{SecureRandom.hex(3)}.com",
                                     verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))
    result = mark(item_id: phishing.public_id)
    assert result.error?
    assert_includes mcp_text(result), Classifiable::REFUSAL_MESSAGES[:not_suspicious]

    mark
    result = mark
    assert result.error?
    assert_includes mcp_text(result), Classifiable::REFUSAL_MESSAGES[:already_marked_clean]
  end

  # The state is bound to marked_clean_at, so after the change the same
  # answer asks again (and the guard then refuses).
  test "a replayed answer does not mark the item again" do
    question = McpTools::MarkClean.call(server_context: mcp_modern_context(@user), item_id: @item.public_id)
    context = mcp_modern_context(@user, input_responses: mcp_confirmation("accept"), request_state: question.request_state)

    assert_not McpTools::MarkClean.call(server_context: context, item_id: @item.public_id).error?
    marked_at = @item.reload.marked_clean_at

    replay = McpTools::MarkClean.call(server_context: context, item_id: @item.public_id)
    assert replay.error?
    assert_equal marked_at, @item.reload.marked_clean_at
  end

  test "the question puts the action first and cuts a very long value" do
    long = Phish::Url.create!(url: "https://long.example/#{"a" * 2_000}",
                              verdict: Verdict.create!(classification: "suspicious", confidence_score: 0.5))

    question = McpTools::MarkClean.call(server_context: mcp_modern_context(@user), item_id: long.public_id)

    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert message.start_with?("Mark as clean"), message
    assert_includes message, "It leaves the review queue of every reviewer."
    assert_includes message, long.public_id
    assert_operator message.length, :<, 300
  end
end
