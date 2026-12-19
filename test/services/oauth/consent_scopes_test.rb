# frozen_string_literal: true

require "test_helper"

class Oauth::ConsentScopesTest < ActiveSupport::TestCase
  # A user at this level with the mcp_staff_tools flag on for them.
  def staff(level)
    create_test_user(access_level: level).tap { |user| Flipper.enable(:mcp_staff_tools, user) }
  end

  test "blank request means every scope the person may grant" do
    assert_equal "check review cases protections iok",
                 Oauth::ConsentScopes.new(user: staff(:admin), requested: nil, previous: nil).requested_scope
  end

  test "a request keeps its mcp scopes in order and always holds check" do
    consent = Oauth::ConsentScopes.new(user: staff(:admin), requested: "iok read review", previous: nil)

    assert_equal "check review iok", consent.requested_scope
  end

  test "a trusted user cannot grant admin scopes, even when posted" do
    consent = Oauth::ConsentScopes.new(user: staff(:trusted), requested: "check review cases", previous: nil)

    assert_equal "check review", consent.requested_scope
    assert_equal "check review", consent.granted_scope(%w[review cases])
  end

  test "scopes start unchecked unless granted before" do
    consent = Oauth::ConsentScopes.new(user: staff(:admin), requested: nil, previous: "check cases")

    assert_equal({ "review" => false, "cases" => true, "protections" => false, "iok" => false },
                 consent.items.to_h { |item| [ item.scope.name, item.checked ] })
  end

  test "granted scope is check plus the checked names that were requested" do
    consent = Oauth::ConsentScopes.new(user: staff(:admin), requested: "check cases iok", previous: nil)

    assert_equal "check cases", consent.granted_scope(%w[cases review bogus])
    assert_equal "check", consent.granted_scope(nil)
  end

  test "staff scopes drop when the flag is off" do
    admin = create_test_user(access_level: :admin)

    assert_equal "check", Oauth::ConsentScopes.new(user: admin, requested: nil, previous: nil).requested_scope
  end

  test "a user gets no checkboxes" do
    consent = Oauth::ConsentScopes.new(user: create_test_user, requested: nil, previous: nil)

    assert_equal "check", consent.requested_scope
    assert_empty consent.items
  end
end
