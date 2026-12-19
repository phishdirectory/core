# frozen_string_literal: true

require "test_helper"

class OauthDiscoveryTest < ActionDispatch::IntegrationTest
  test "authorization server metadata" do
    get "/.well-known/oauth-authorization-server"

    assert_response :success
    body = response.parsed_body
    assert_equal "http://www.example.com", body["issuer"]
    assert_equal McpTools::Scopes::NAMES, body["scopes_supported"]
    assert_equal %w[S256], body["code_challenge_methods_supported"]
    assert_equal %w[none], body["token_endpoint_auth_methods_supported"]
    assert_equal true, body["client_id_metadata_document_supported"]
    assert_equal "http://www.example.com/oauth/authorize", body["authorization_endpoint"]
    assert_equal "http://www.example.com/oauth/token", body["token_endpoint"]
    assert_equal "http://www.example.com/oauth/register", body["registration_endpoint"]
    assert_equal "http://www.example.com/docs/oauth", body["service_documentation"]
  end

  test "protected resource metadata, with and without the mcp suffix" do
    %w[/.well-known/oauth-protected-resource /.well-known/oauth-protected-resource/mcp].each do |path|
      get path

      assert_response :success
      assert_equal "http://www.example.com/mcp", response.parsed_body["resource"]
      assert_equal "phish.directory", response.parsed_body["resource_name"]
      assert_equal [ "http://www.example.com" ], response.parsed_body["authorization_servers"]
    end
  end

  test "protected resource metadata for another path is not found" do
    get "/.well-known/oauth-protected-resource/other"

    assert_response :not_found
  end
end
