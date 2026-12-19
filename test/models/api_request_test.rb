# frozen_string_literal: true

require "test_helper"

class ApiRequestTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user
    @api_key = @user.user_api_keys.create!(name: "Test Key")
  end

  test "creates api request with valid attributes" do
    request = ApiRequest.create!(
      authenticatable: @api_key,
      user: @user,
      request_path: "/api/v1/domain/check",
      request_method: "GET",
      ip_address: "127.0.0.1",
      user_agent: "TestClient/1.0.0",
      response_code: 200,
      duration_ms: 50,
      requested_at: Time.current
    )

    assert request.persisted?
    assert_equal @api_key, request.authenticatable
    assert_equal @user, request.user
  end

  test "validates presence of required fields" do
    request = ApiRequest.new

    assert_not request.valid?
    assert_includes request.errors[:request_path], "can't be blank"
    assert_includes request.errors[:request_method], "can't be blank"
    assert_includes request.errors[:requested_at], "can't be blank"
  end

  test "user_api_key? returns true for user API key authenticatable" do
    request = ApiRequest.new(authenticatable: @api_key)
    assert request.user_api_key?
    assert_not request.service_key?
  end

  test "scopes filter correctly" do
    # Pin the clock to midday. The offsets below reach back three hours, which
    # crosses midnight (and drops out of the `today` scope) whenever the suite
    # runs in the first two hours of a UTC day.
    travel_to Time.current.beginning_of_day + 12.hours

    # Create some test requests
    3.times do |i|
      ApiRequest.create!(
        authenticatable: @api_key,
        request_path: "/api/v1/test",
        request_method: "GET",
        response_code: 200,
        duration_ms: 50 + i,
        requested_at: i.hours.ago
      )
    end

    ApiRequest.create!(
      authenticatable: @api_key,
      request_path: "/api/v1/test",
      request_method: "GET",
      response_code: 500,
      duration_ms: 50,
      requested_at: Time.current
    )

    assert_equal 3, ApiRequest.successful.count
    assert_equal 1, ApiRequest.server_errors.count
    assert_equal 4, ApiRequest.for_user_keys.count
    assert_equal 4, ApiRequest.today.count
  end

  test "parsed_request_headers returns hash from JSON" do
    headers = { "content-type" => "application/json" }
    request = ApiRequest.new(request_headers: headers.to_json)

    assert_equal headers, request.parsed_request_headers
  end

  test "parsed_request_headers returns empty hash for invalid JSON" do
    request = ApiRequest.new(request_headers: "not json")

    assert_equal({}, request.parsed_request_headers)
  end
  test "an oauth application request is found by its scope and says so" do
    application = Doorkeeper::Application.create!(name: "Claude", redirect_uri: "https://claude.ai/cb",
                                                  confidential: false, dynamic: true, scopes: "check")
    oauth = ApiRequest.create!(authenticatable: application, user: @user, request_path: "/mcp", request_method: "POST",
                               requested_at: Time.current, mcp_tool: "pd_check_value", mcp_intent: "Is this link safe?")
    key = ApiRequest.create!(authenticatable: @api_key, request_path: "/api/v1/domain/check", request_method: "GET",
                             requested_at: Time.current)

    assert oauth.oauth_application?
    assert_not key.oauth_application?
    assert_equal [ oauth ], ApiRequest.for_oauth_applications.to_a
  end
end
