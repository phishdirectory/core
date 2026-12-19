# frozen_string_literal: true

require "test_helper"

class OauthAuthorizeTest < ActionDispatch::IntegrationTest
  setup do
    @application = Doorkeeper::Application.create!(
      name: "Authorize Test App",
      redirect_uri: "https://example.com/callback",
      scopes: "read"
    )
  end

  def authorize_params
    { client_id: @application.uid, redirect_uri: "https://example.com/callback",
      response_type: "code", scope: "read" }
  end

  test "a signed-out person is sent to the login page" do
    get oauth_authorization_path, params: authorize_params

    assert_redirected_to login_path
  end

  test "after login the person returns to the consent page" do
    get oauth_authorization_path, params: authorize_params
    assert_redirected_to login_path

    sign_in create_test_user

    assert_equal oauth_authorization_path, path
    assert_includes response.body, "Authorize Test App"
  end

  test "a signed-in person sees the consent page" do
    sign_in create_test_user

    get oauth_authorization_path, params: authorize_params

    assert_response :success
    assert_includes response.body, "Authorize Test App"
  end
end
