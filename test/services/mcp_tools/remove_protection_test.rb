# frozen_string_literal: true

require "test_helper"

class McpTools::RemoveProtectionTest < ActiveSupport::TestCase
  setup do
    @admin = create_test_user(access_level: :admin)
    @protection = Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: "example.org",
                                            protected_by: create_test_user(access_level: :admin))
  end

  def remove(user: @admin, scopes: %w[check protections], **arguments)
    mcp_confirmed_call(McpTools::RemoveProtection, user: user, scopes: scopes,
                       **{ protection_id: @protection.public_id }.merge(arguments))
  end

  test "is destructive" do
    assert McpTools::RemoveProtection.annotations_value.destructive_hint
    assert_not McpTools::RemoveProtection.annotations_value.read_only_hint
  end

  test "asks first, then removes the protection and records the admin" do
    question = McpTools::RemoveProtection.call(server_context: mcp_modern_context(@admin),
                                               protection_id: @protection.public_id)
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)
    assert_includes message, "example.org"
    assert @protection.reload.kept?

    result = remove

    assert_not result.error?, mcp_text(result)
    assert_equal({ protection_id: @protection.public_id, value: "example.org", changed: true, not_changed: nil },
                 result.structured_content)
    assert @protection.reload.discarded?
    assert_nil Phish::Domain.protection_for("example.org")
    assert_equal @admin.pd_id, @protection.versions.last.whodunnit
  end

  test "a protection that is removed already is not found" do
    @protection.discard!

    result = remove

    assert result.error?
    assert_includes mcp_text(result), "not found"
  end

  test "a replayed answer after the change does nothing" do
    question = McpTools::RemoveProtection.call(server_context: mcp_modern_context(@admin),
                                               protection_id: @protection.public_id)
    context = -> { mcp_modern_context(@admin, input_responses: mcp_confirmation("accept"), request_state: question.request_state) }
    McpTools::RemoveProtection.call(server_context: context.call, protection_id: @protection.public_id)
    versions = @protection.versions.count

    result = McpTools::RemoveProtection.call(server_context: context.call, protection_id: @protection.public_id)

    assert result.error?
    assert_equal versions, @protection.versions.count
  end

  test "a confirmed removal of a protection that another admin removed meanwhile is not found" do
    # The tool loads the protection before the person confirms. Another
    # admin removes it while the question is open.
    protection_id = @protection.id
    other_admin = Object.new
    other_admin.define_singleton_method(:call) do |*, **|
      Phish::Protection.find(protection_id).discard!
      :accept
    end

    result = McpTools::Confirmation.stub(:new, ->(*, **) { other_admin }) do
      mcp_call(McpTools::RemoveProtection, user: @admin, scopes: %w[check protections],
                                           protection_id: @protection.public_id)
    end
    versions = @protection.versions.count

    assert result.error?
    assert_includes mcp_text(result), "not found"
    assert_equal 2, versions, "one version for the create and one for the removal of the other admin"
  end

  test "the question cuts a long value and keeps the protection ID" do
    long = Phish::Protection.create!(protectable_type: "Phish::Url", protectable_value: "https://example.org/#{"a" * 2_000}",
                                     protected_by: @admin)

    question = McpTools::RemoveProtection.call(server_context: mcp_modern_context(@admin),
                                               protection_id: long.public_id)
    message = question.input_requests.fetch(McpTools::Confirmation::KEY).dig(:params, :message)

    assert_includes message, long.public_id
    assert_operator message.length, :<, 250
  end

  test "a cancel changes nothing" do
    result = remove(answer: mcp_confirmation("cancel"))

    assert_equal "cancelled", result.structured_content[:not_changed]
    assert @protection.reload.kept?
  end

  test "a client that cannot confirm gets the protections page" do
    result = mcp_call(McpTools::RemoveProtection, user: @admin, scopes: %w[check protections],
                                                  protection_id: @protection.public_id)

    assert result.error?
    assert_match %r{/admin/protections\.\z}, mcp_text(result)
    assert @protection.reload.kept?
  end

  test "the scope is missing" do
    result = remove(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "Protections"
  end

  test "the account level is too low" do
    result = remove(user: create_test_user(access_level: :trusted))

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end
end
