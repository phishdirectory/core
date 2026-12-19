# frozen_string_literal: true

require "test_helper"

class OauthRegistrationTest < ActionDispatch::IntegrationTest
  def register(body)
    post "/oauth/register", params: body.to_json, headers: { "Content-Type" => "application/json" }
  end

  test "registers a public mcp client" do
    assert_difference -> { Doorkeeper::Application.count }, 1 do
      register(client_name: "Claude", redirect_uris: [ "https://claude.ai/api/mcp/auth_callback" ])
    end

    assert_response :created
    application = Doorkeeper::Application.order(:created_at).last
    assert_equal "Claude", application.name
    assert application.dynamic?
    assert_not application.confidential?
    assert_nil application.reload.secret

    body = response.parsed_body
    assert_equal application.uid, body["client_id"]
    assert_equal "none", body["token_endpoint_auth_method"]
    assert_equal "check review cases protections iok", body["scope"]
    assert_equal [ "https://claude.ai/api/mcp/auth_callback" ], body["redirect_uris"]
    assert_not body.key?("client_secret")
  end

  test "accepts a loopback redirect for a local client" do
    register(client_name: "Claude Code", redirect_uris: [ "http://localhost:33418/callback" ])

    assert_response :created
  end

  test "names a client with no name" do
    register(redirect_uris: [ "https://example.com/callback" ])

    assert_equal Oauth::ClientRegistration::DEFAULT_NAME, response.parsed_body["client_name"]
  end

  test "refuses a plain http redirect to another host" do
    register(redirect_uris: [ "http://example.com/callback" ])

    assert_response :bad_request
    assert_equal "invalid_redirect_uri", response.parsed_body["error"]
  end

  test "refuses a request with no redirect uris" do
    register(client_name: "No redirect")

    assert_response :bad_request
    assert_equal "invalid_redirect_uri", response.parsed_body["error"]
  end

  test "refuses a confidential client" do
    register(redirect_uris: [ "https://example.com/callback" ], token_endpoint_auth_method: "client_secret_basic")

    assert_response :bad_request
    assert_equal "invalid_client_metadata", response.parsed_body["error"]
  end

  test "refuses a client without the authorization_code grant" do
    register(redirect_uris: [ "https://example.com/callback" ], grant_types: [ "client_credentials" ])

    assert_equal "invalid_client_metadata", response.parsed_body["error"]
  end

  test "accepts extra grant types and returns only the ones it offers" do
    register(redirect_uris: [ "https://example.com/callback" ],
             grant_types: [ "authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer" ])

    assert_response :created
    assert_equal %w[authorization_code refresh_token], response.parsed_body["grant_types"]
  end

  test "refuses a client without the code response type" do
    register(redirect_uris: [ "https://example.com/callback" ], response_types: [ "token" ])

    assert_equal "invalid_client_metadata", response.parsed_body["error"]
  end

  test "refuses a body that is not a json object" do
    post "/oauth/register", params: "[1]", headers: { "Content-Type" => "application/json" }

    assert_response :bad_request
  end
end
