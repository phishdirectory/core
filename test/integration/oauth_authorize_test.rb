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

  test "a signed-in person who approves is sent back with a code" do
    sign_in create_test_user

    post oauth_authorization_path, params: authorize_params

    assert_response :redirect
    assert_match %r{\Ahttps://example\.com/callback\?code=[^&]+\z}, response.location
  end

  # The token endpoint inherits base_metal_controller, not base_controller, so
  # it must keep working without a session or a CSRF token.
  test "the token endpoint answers a client_credentials request without a session" do
    ActionController::Base.allow_forgery_protection = true

    post oauth_token_path, params: {
      grant_type: "client_credentials", client_id: @application.uid,
      client_secret: @application.plaintext_secret || @application.secret, scope: "read"
    }

    assert_response :success
    assert response.parsed_body["access_token"].present?
  ensure
    ActionController::Base.allow_forgery_protection = false
  end
end
