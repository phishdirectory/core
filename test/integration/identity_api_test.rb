# frozen_string_literal: true

require "test_helper"

# The identity endpoint answered differently for "no such user", "no password
# set" and "account not active", and the last one echoed the status back. Any
# holder of a service key could enumerate the user base and read account state.
class IdentityApiTest < ActionDispatch::IntegrationTest
  PASSWORD = "Str0ng-Passw0rd!"

  setup do
    @service = create_test_service
    @key = @service.service_keys.create!
    @headers = api_headers(api_key: @key.plaintext_key)
    Flipper.enable(:identity_api_enabled)
  end

  teardown do
    Flipper.disable(:identity_api_enabled)
  end

  def authenticate(email:, password: PASSWORD)
    post api_v1_identity_authenticate_path,
         params: { email: email, password: password }.to_json,
         headers: @headers
  end

  def user_with_password
    user = create_test_user
    user.update!(password: PASSWORD, password_confirmation: PASSWORD)
    user
  end

  test "correct credentials authenticate" do
    user = user_with_password

    authenticate(email: user.email)

    assert_response :success
    body = JSON.parse(response.body)
    assert body["authenticated"]
    assert_equal user.pd_id, body["pd_id"]
  end

  test "every failure looks identical" do
    with_password = user_with_password
    without_password = create_test_user
    suspended = user_with_password
    suspended.update_column(:status, "suspended")

    responses = [
      -> { authenticate(email: "nobody-#{SecureRandom.hex(4)}@example.com") },
      -> { authenticate(email: without_password.email) },
      -> { authenticate(email: suspended.email) },
      -> { authenticate(email: with_password.email, password: "wrong-password") }
    ].map do |request|
      request.call
      [ response.status, response.body ]
    end

    assert_equal 1, responses.map(&:first).uniq.size,
                 "different statuses let a caller tell these cases apart"
    assert_equal 1, responses.map(&:last).uniq.size,
                 "different bodies enumerate the user base"
  end

  test "a failure never reveals account status" do
    suspended = user_with_password
    suspended.update_column(:status, "suspended")

    authenticate(email: suspended.email)

    assert_response :unauthorized
    assert_no_match(/suspended/i, response.body)
  end

  test "a missing parameter is still a clear client error" do
    post api_v1_identity_authenticate_path,
         params: { email: "someone@example.com" }.to_json,
         headers: @headers

    assert_response :bad_request
  end

  test "creating a user notifies subscribed webhooks" do
    webhook = @service.service_webhooks.create!(url: "https://hooks.example.com/users", events: [ "user.created" ])

    post api_v1_identity_users_path,
         params: { email: "new-#{SecureRandom.hex(4)}@example.com", first_name: "New", last_name: "Person" }.to_json,
         headers: @headers

    assert_response :created
    assert_equal 1, webhook.deliveries.where(event: "user.created").count
  end

  test "creating a user does not send the user's email to other services" do
    other = create_test_service.service_webhooks.create!(url: "https://hooks.example.com/other", events: [ "user.created" ])

    post api_v1_identity_users_path,
         params: { email: "new-#{SecureRandom.hex(4)}@example.com", first_name: "New", last_name: "Person" }.to_json,
         headers: @headers

    assert_response :created
    assert_equal 0, other.deliveries.count
  end

  test "updating a user succeeds" do
    user = create_test_user

    put api_v1_identity_user_path(user.pd_id), params: { first_name: "Renamed" }.to_json, headers: @headers

    assert_response :success
    assert_equal "Renamed", user.reload.first_name
  end

  test "a user created with skip_confirmation is verified and survives the unverified cleanup" do
    post api_v1_identity_users_path,
         params: {
           email: "verified-#{SecureRandom.hex(4)}@example.com", first_name: "Pre", last_name: "Verified",
           skip_confirmation: true
         }.to_json,
         headers: @headers
    user = User.find_by!(pd_id: JSON.parse(response.body)["pd_id"])
    user.update_column(:created_at, 8.days.ago)

    CleanupUnverifiedAccountsJob.perform_now

    assert user.reload.email_verified_at.present?
    assert user.active?
  end

  test "users are found by pd_id, public id and UUID" do
    user = create_test_user

    [ user.pd_id, user.public_id, user.id ].each do |id|
      get api_v1_identity_user_path(id), headers: @headers

      assert_response :success
      assert_equal user.pd_id, JSON.parse(response.body)["pd_id"]
    end
  end
end
