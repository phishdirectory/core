# frozen_string_literal: true

require "test_helper"

class ApiCredentialTest < ActionDispatch::IntegrationTest
  setup do
    @user = create_test_user
    @key = @user.user_api_keys.create!(name: "Test Key").plaintext_key
  end

  def headers
    { "Accept" => "application/json", "User-Agent" => "TestClient/1.0.0" }
  end

  test "the key is accepted from the api_key parameter" do
    get api_v1_user_me_path, params: { api_key: @key }, headers: headers

    assert_response :success
  end

  test "the key is accepted with the Token scheme" do
    get api_v1_user_me_path, headers: headers.merge("Authorization" => "Token token=\"#{@key}\"")

    assert_response :success
  end

  test "a service key on the service auth endpoint" do
    service_key = create_test_service.service_keys.create!.plaintext_key

    post api_v1_auth_authenticate_path, headers: headers.merge("X-API-Key" => service_key)

    assert_response :success
  end

  test "a user key does not pass for a service key" do
    post api_v1_auth_authenticate_path, headers: headers.merge("Authorization" => "Bearer #{@key}")

    assert_response :unauthorized
  end

  test "a plain user gets a 403 from the admin API" do
    post api_v1_admin_domain_bulk_import_path, params: { domains: [ "a.com" ] }.to_json,
                                              headers: api_headers(api_key: @key)

    assert_response :forbidden
    assert_equal "Admin access required", JSON.parse(response.body)["error"]
  end

  test "a key sent as a parameter is throttled as a key, not as an anonymous caller" do
    store = ActiveSupport::Cache::MemoryStore.new
    original = Rack::Attack.cache.store
    Rack::Attack.cache.store = store

    request = Rack::Attack::Request.new(Rack::MockRequest.env_for("/api/v1/user/me?api_key=#{@key}"))

    assert_equal @key, ApiCredential.from(request)
  ensure
    Rack::Attack.cache.store = original
  end
end
