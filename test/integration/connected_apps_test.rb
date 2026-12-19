# frozen_string_literal: true

require "test_helper"

class ConnectedAppsTest < ActionDispatch::IntegrationTest
  setup do
    @user = create_test_user
    @claude = Doorkeeper::Application.create!(name: "Claude", redirect_uri: "https://claude.ai/cb",
                                              confidential: false, dynamic: true,
                                              scopes: McpTools::Scopes::NAMES.join(" "))
  end

  def token_for(user, scopes: "check cases")
    Doorkeeper::AccessToken.create!(application: @claude, resource_owner_id: user.id, scopes: scopes,
                                    expires_in: 2.hours)
  end

  test "a signed-in person sees the app and its scope labels" do
    token_for(@user)
    sign_in @user

    get oauth_authorized_applications_path

    assert_response :success
    assert_includes response.body, "Connected apps"
    assert_includes response.body, "Claude"
    assert_includes response.body, "Check"
    assert_includes response.body, "Report cases"
  end

  test "revoke ends every token of that app for that person and none of another person's" do
    mine = [ token_for(@user), token_for(@user, scopes: "check") ]
    other = token_for(create_test_user)
    sign_in @user

    delete oauth_authorized_application_path(@claude)

    assert_redirected_to oauth_authorized_applications_url
    assert mine.all? { |token| token.reload.revoked? }
    assert_not other.reload.revoked?
  end

  test "a signed-out person is sent to the login page" do
    get oauth_authorized_applications_path

    assert_redirected_to login_path
  end
end
