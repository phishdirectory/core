# frozen_string_literal: true

require "test_helper"

# Other services read these user documents, so their keys are an API
# contract. User::API_ATTRIBUTES is their one source; each endpoint picks its
# own keys, and these tests pin them.
class UserJsonContractTest < ActionDispatch::IntegrationTest
  PASSWORD = "Str0ng-Passw0rd!"

  setup do
    @user = create_test_user
    @user.update!(password: PASSWORD, password_confirmation: PASSWORD)
  end

  test "the session user document" do
    sign_in(@user)

    get auth_me_path

    assert_response :success
    assert_equal %w[pd_id public_id email name username access_level email_verified], response.parsed_body["user"].keys
    assert_equal @user.full_name, response.parsed_body.dig("user", "name")
  end

  test "the API user document" do
    api_key = UserApiKey.create!(user: @user, name: "Contract Key")

    get api_v1_user_me_path, headers: api_headers(api_key: api_key.plaintext_key)

    assert_response :success
    user = response.parsed_body["user"]
    assert_equal %w[id pd_id email username first_name last_name full_name access_level status created_at updated_at], user.keys
    assert_equal @user.public_id, user["id"]
  end

  test "the identity documents" do
    Flipper.enable(:identity_api_enabled)
    service = create_test_service
    headers = api_headers(api_key: service.service_keys.create!.plaintext_key)

    get api_v1_identity_user_path(@user.pd_id), headers: headers

    assert_response :success
    assert_equal %w[pd_id public_id email first_name last_name full_name username status access_level staff pd_dev
                    email_verified has_password locked_at created_at updated_at], response.parsed_body.keys
    assert_equal true, response.parsed_body["has_password"]

    post api_v1_identity_authenticate_path, params: { email: @user.email, password: PASSWORD }.to_json, headers: headers

    assert_response :success
    assert_equal %w[authenticated pd_id public_id email access_level], response.parsed_body.keys
  ensure
    Flipper.disable(:identity_api_enabled)
  end

  test "the OpenID Connect claims" do
    application = Doorkeeper::Application.create!(name: "Contract App", redirect_uri: "https://example.com/callback")
    token = Doorkeeper::AccessToken.create!(application: application, resource_owner_id: @user.id, scopes: "read admin")

    get "/oauth/userinfo", headers: { "Authorization" => "Bearer #{token.token}" }

    assert_response :success
    assert_equal %w[sub name given_name family_name preferred_username picture updated_at email email_verified
                    admin superadmin owner staff pd_dev access_level], response.parsed_body.keys
    assert_equal false, response.parsed_body["admin"]
  end
end
