# frozen_string_literal: true

require "test_helper"

class McpTools::ScopesTest < ActiveSupport::TestCase
  test "names are the five mcp scopes in order" do
    assert_equal %w[check review cases protections iok], McpTools::Scopes::NAMES
  end

  test "expand keeps only mcp names in order" do
    assert_equal %w[check cases], McpTools::Scopes.expand("read cases check bogus")
    assert_equal [], McpTools::Scopes.expand(nil)
  end

  test "a user can consent to check only" do
    assert_equal %w[check], McpTools::Scopes.consentable_for(create_test_user).map(&:name)
  end

  test "an admin gets staff scopes only with the flag" do
    admin = create_test_user(access_level: :admin)
    assert_equal %w[check], McpTools::Scopes.consentable_for(admin).map(&:name)

    Flipper.enable(:mcp_staff_tools, admin)
    assert_equal McpTools::Scopes::NAMES, McpTools::Scopes.consentable_for(admin).map(&:name)
  end

  test "a trusted user with the flag gets check and review" do
    user = create_test_user(access_level: :trusted)
    Flipper.enable(:mcp_staff_tools, user)

    assert_equal %w[check review], McpTools::Scopes.consentable_for(user).map(&:name)
  end

  test "label gives the consent label, or the name for another scope" do
    assert_equal "Report cases", McpTools::Scopes.label("cases")
    assert_equal "read", McpTools::Scopes.label("read")
  end
end
