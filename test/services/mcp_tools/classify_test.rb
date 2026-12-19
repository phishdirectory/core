# frozen_string_literal: true

require "test_helper"

class McpTools::ClassifyTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user(access_level: :trusted)
    @item = Phish::Domain.create!(domain: "classify-#{SecureRandom.hex(3)}.com",
                                  verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))
    @category = "impersonation"
  end

  def classify(user: @user, scopes: [ "check", "review" ], **arguments)
    mcp_confirmed_call(McpTools::Classify, user: user, scopes: scopes,
                       **{ item_id: @item.public_id, scam_category: @category }.merge(arguments))
  end

  test "asks first, then adds the classification with the reviewer as its author" do
    question = McpTools::Classify.call(server_context: mcp_modern_context(@user),
                                       item_id: @item.public_id, scam_category: @category)
    assert_kind_of MCP::Server::InputRequiredResult, question
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert_includes message, @item.domain
    assert_includes message, "Impersonation Scams"
    assert_not @item.classified_by?(@user), "the question changes nothing"

    result = classify(scam_subcategory: "bank_financial", notes: "A fake bank login.")

    assert_not result.error?, mcp_text(result)
    assert_equal({ item_id: @item.public_id, changed: true, not_changed: nil }, result.structured_content)
    classification = @item.scam_classifications.sole
    assert_equal @user, classification.user
    assert_equal "impersonation", classification.scam_category
    assert_equal "bank_financial", classification.scam_subcategory
    assert_equal "A fake bank login.", classification.notes
  end

  test "a decline changes nothing and is not an error" do
    result = classify(answer: mcp_confirmation("decline"))

    assert_not result.error?
    assert_equal({ item_id: @item.public_id, changed: false, not_changed: "declined" }, result.structured_content)
    assert_not @item.classified_by?(@user)
  end

  test "a cancel changes nothing" do
    result = classify(answer: mcp_confirmation("cancel"))

    assert_equal "cancelled", result.structured_content[:not_changed]
    assert_not @item.classified_by?(@user)
  end

  test "a client that cannot confirm gets the page of the item" do
    result = mcp_call(McpTools::Classify, user: @user, scopes: [ "check", "review" ],
                                          item_id: @item.public_id, scam_category: @category)

    assert result.error?
    assert_includes mcp_text(result), "This client cannot ask you to confirm changes."
    assert_includes mcp_text(result), "/dashboard/classifications/domain/#{@item.public_id}"
    assert_not @item.classified_by?(@user)
  end

  test "the scope is missing" do
    result = classify(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Review queue"
  end

  test "the account level is too low" do
    result = classify(user: create_test_user)

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end

  test "an unknown item, or an id of another kind, is not found" do
    email = Phish::Email.create!(email: "x-#{SecureRandom.hex(3)}@example.com")

    [ "dom_doesnotexist", email.public_id, "nonsense" ].each do |item_id|
      result = classify(item_id: item_id)
      assert result.error?, item_id
      assert_includes mcp_text(result), "not found", item_id
    end
  end

  test "a category or subcategory outside the taxonomy is refused before the question" do
    result = classify(scam_category: "made_up")
    assert result.error?
    assert_includes mcp_text(result), "scam_categories"

    result = classify(scam_subcategory: "romance")
    assert result.error?
    assert_includes mcp_text(result), "romance"
    assert_not @item.classified_by?(@user)
  end

  test "each guard of the model" do
    classify
    result = classify
    assert result.error?
    assert_includes mcp_text(result), Classifiable::REFUSAL_MESSAGES[:already_classified]

    clean = Phish::Domain.create!(domain: "clean-#{SecureRandom.hex(3)}.com",
                                  verdict: Verdict.create!(classification: "clean", confidence_score: 0.9))
    result = classify(item_id: clean.public_id)
    assert_includes mcp_text(result), Classifiable::REFUSAL_MESSAGES[:not_classifiable]

    marked = Phish::Domain.create!(domain: "marked-#{SecureRandom.hex(3)}.com", marked_clean_at: Time.current,
                                   verdict: Verdict.create!(classification: "suspicious", confidence_score: 0.5))
    result = classify(item_id: marked.public_id)
    assert_includes mcp_text(result), Classifiable::REFUSAL_MESSAGES[:marked_clean]
  end

  test "a guard that fails between the question and the answer stops the change" do
    question = McpTools::Classify.call(server_context: mcp_modern_context(@user),
                                       item_id: @item.public_id, scam_category: @category)
    @item.update!(marked_clean_at: Time.current)

    context = mcp_modern_context(@user, input_responses: mcp_confirmation("accept"), request_state: question.request_state)
    result = McpTools::Classify.call(server_context: context, item_id: @item.public_id, scam_category: @category)

    assert result.error?
    assert_includes mcp_text(result), Classifiable::REFUSAL_MESSAGES[:marked_clean]
  end

  test "the question puts the action first and cuts a very long value" do
    long = Phish::Url.create!(url: "https://long.example/#{"a" * 2_000}",
                              verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))

    question = McpTools::Classify.call(server_context: mcp_modern_context(@user),
                                       item_id: long.public_id, scam_category: @category)

    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert message.start_with?("Classify as Impersonation Scams"), message
    assert_includes message, long.public_id
    assert_operator message.length, :<, 300
    assert_not @item.classified_by?(@user)
  end

  test "the question shows a cut preview of the notes" do
    notes = "A fake bank login. #{"x" * 500}"
    question = McpTools::Classify.call(server_context: mcp_modern_context(@user), item_id: @item.public_id,
                                       scam_category: @category, notes: notes)

    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert_includes message, "Notes: A fake bank login."
    assert_not_includes message, "x" * 200
  end

  test "the question has no notes line when there are no notes" do
    question = McpTools::Classify.call(server_context: mcp_modern_context(@user),
                                       item_id: @item.public_id, scam_category: @category)

    assert_not_includes question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message), "Notes"
  end

  test "an answer used again after the change is refused and adds no second classification" do
    arguments = { item_id: @item.public_id, scam_category: @category }
    question = McpTools::Classify.call(server_context: mcp_modern_context(@user), **arguments)
    context = -> { mcp_modern_context(@user, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }

    first = McpTools::Classify.call(server_context: context.call, **arguments)
    replay = McpTools::Classify.call(server_context: context.call, **arguments)

    assert_not first.error?, mcp_text(first)
    assert replay.error?
    assert_includes mcp_text(replay), Classifiable::REFUSAL_MESSAGES[:already_classified]
    assert_equal 1, Scam::Classification.where(classifiable: @item).count
  end
end
