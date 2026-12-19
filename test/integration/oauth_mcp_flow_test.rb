# frozen_string_literal: true

require "test_helper"

# The consent page for MCP clients (dynamic applications), and the rules that
# keep every other application on Doorkeeper's normal behaviour.
class OauthMcpFlowTest < ActionDispatch::IntegrationTest
  REDIRECT = "https://claude.ai/api/mcp/auth_callback"
  RESOURCE = "http://www.example.com/mcp"

  setup do
    @verifier = SecureRandom.urlsafe_base64(48)
    @challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(@verifier), padding: false)
  end

  def register(redirect_uri = REDIRECT)
    post "/oauth/register", params: { client_name: "Claude", redirect_uris: [ redirect_uri ] }.to_json,
                            headers: { "Content-Type" => "application/json" }
    assert_response :created
    response.parsed_body["client_id"]
  end

  def staff(level)
    create_test_user(access_level: level).tap { |user| Flipper.enable(:mcp_staff_tools, user) }
  end

  def mcp_params(client_id, redirect_uri: REDIRECT, **extra)
    { client_id: client_id, redirect_uri: redirect_uri, response_type: "code", state: "s1",
      code_challenge: @challenge, code_challenge_method: "S256" }.merge(extra)
  end

  def code_from(location)
    Rack::Utils.parse_query(URI(location).query).fetch("code")
  end

  # Approves the consent page and trades the code for tokens.
  def approve_and_exchange(client_id, redirect_uri: REDIRECT, **extra)
    post oauth_authorization_path, params: mcp_params(client_id, redirect_uri: redirect_uri, **extra)
    assert_response :redirect
    code = code_from(response.location)

    post oauth_token_path, params: { grant_type: "authorization_code", code: code, redirect_uri: redirect_uri,
                                     client_id: client_id, code_verifier: @verifier }
    assert_response :success
    response.parsed_body
  end

  def checkboxes
    response.body.scan(/name="scopes\[\]"[^>]*>/)
  end

  test "dynamic app, no scope: an admin with the flag sees four boxes, all unchecked" do
    client_id = register
    sign_in staff(:admin)

    get oauth_authorization_path, params: mcp_params(client_id)

    assert_response :success
    assert_includes response.body, "Claude"
    assert_includes response.body, "claude.ai"
    assert_includes response.body, "Checks links, emails, phone numbers and domains"
    assert_equal 4, checkboxes.size
    assert checkboxes.none? { |box| box.include?("checked") }
    %w[Review\ queue Report\ cases Protections IOK\ indicators].each { |label| assert_includes response.body, label }
  end

  test "dynamic app: a user sees no boxes and the token holds exactly check" do
    client_id = register
    sign_in create_test_user

    get oauth_authorization_path, params: mcp_params(client_id)
    assert_response :success
    assert_empty checkboxes

    tokens = approve_and_exchange(client_id, scopes: %w[cases])
    assert_equal "check", tokens["scope"]
  end

  test "dynamic app: the token holds check plus the checked scopes" do
    client_id = register
    sign_in staff(:admin)

    tokens = approve_and_exchange(client_id, scopes: %w[cases])

    assert_equal "check cases", tokens["scope"]
  end

  test "dynamic app: a trusted user posting scopes[]=cases gets check review at most" do
    client_id = register
    sign_in staff(:trusted)

    tokens = approve_and_exchange(client_id, scope: "check review cases", scopes: %w[review cases])

    assert_equal "check review", tokens["scope"]
  end

  test "dynamic app without code_challenge is refused" do
    client_id = register
    sign_in create_test_user

    post oauth_authorization_path, params: mcp_params(client_id).except(:code_challenge, :code_challenge_method)

    assert_no_match(/[?&]code=/, response.location.to_s)
    assert_not_equal 200, response.status
  end

  test "a resource other than /mcp is refused with 400" do
    client_id = register
    sign_in create_test_user

    get oauth_authorization_path, params: mcp_params(client_id, resource: "https://evil.example/api")
    assert_response :bad_request

    get oauth_authorization_path, params: mcp_params(client_id, resource: RESOURCE)
    assert_response :success
  end

  test "a loopback redirect works in the test environment" do
    client_id = register("http://localhost:33418/callback")
    sign_in create_test_user

    tokens = approve_and_exchange(client_id, redirect_uri: "http://localhost:33418/callback")

    assert_equal "check", tokens["scope"]
  end

  test "a second consent starts with the earlier scopes checked" do
    client_id = register
    sign_in staff(:admin)
    approve_and_exchange(client_id, scopes: %w[cases])

    get oauth_authorization_path, params: mcp_params(client_id)

    checked = checkboxes.select { |box| box.include?("checked") }
    assert_equal 1, checked.size
    assert_includes checked.first, 'value="cases"'
  end

  test "refresh gives a new refresh token and the old one stops working" do
    client_id = register
    sign_in create_test_user
    tokens = approve_and_exchange(client_id)

    post oauth_token_path, params: { grant_type: "refresh_token", refresh_token: tokens["refresh_token"], client_id: client_id }
    assert_response :success
    refreshed = response.parsed_body
    assert_not_equal tokens["refresh_token"], refreshed["refresh_token"]

    # Doorkeeper revokes the old refresh token when the new access token is
    # first used, as /mcp will do in PR 2.
    use = ActionDispatch::Request.new(Rack::MockRequest.env_for("/", "HTTP_AUTHORIZATION" => "Bearer #{refreshed['access_token']}"))
    assert Doorkeeper::OAuth::Token.authenticate(use, :from_bearer_authorization)

    post oauth_token_path, params: { grant_type: "refresh_token", refresh_token: tokens["refresh_token"], client_id: client_id }
    assert_response :bad_request
    assert_equal "invalid_grant", response.parsed_body["error"]
  end

  test "two sign-ins of one dynamic client get separate tokens" do
    client_id = register
    sign_in create_test_user

    first = approve_and_exchange(client_id)
    second = approve_and_exchange(client_id)

    assert_not_equal first["access_token"], second["access_token"]
    assert_not_equal first["refresh_token"], second["refresh_token"]
  end

  class ConfidentialTest < ActionDispatch::IntegrationTest
    REDIRECT = "https://example.com/callback"

    setup do
      @application = Doorkeeper::Application.create!(name: "Partner", redirect_uri: REDIRECT, scopes: "")
      sign_in create_test_user
    end

    def token_scope(**extra)
      post oauth_authorization_path, params: { client_id: @application.uid, redirect_uri: REDIRECT,
                                               response_type: "code" }.merge(extra)
      assert_response :redirect
      code = Rack::Utils.parse_query(URI(response.location).query).fetch("code")

      post oauth_token_path, params: { grant_type: "authorization_code", code: code, redirect_uri: REDIRECT,
                                       client_id: @application.uid, client_secret: @application.secret }
      assert_response :success
      response.parsed_body["scope"]
    end

    test "confidential app, no scope: token has exactly read" do
      assert_equal "read", token_scope
    end

    test "confidential app, scope=read: token has exactly read" do
      assert_equal "read", token_scope(scope: "read")
    end

    test "confidential app, scope=check: token does not have check" do
      assert_equal "read", token_scope(scope: "check")
    end

    test "confidential app, scope=write check: token keeps write and drops check" do
      assert_equal "write", token_scope(scope: "write check")
    end

    test "confidential app, client_credentials: an mcp scope is refused" do
      %w[check cases].each do |scope|
        post oauth_token_path, params: { grant_type: "client_credentials", client_id: @application.uid,
                                         client_secret: @application.secret, scope: scope }

        assert_response :bad_request
        assert_equal "invalid_scope", response.parsed_body["error"]
      end
    end

    test "confidential app, client_credentials: read still works" do
      post oauth_token_path, params: { grant_type: "client_credentials", client_id: @application.uid,
                                       client_secret: @application.secret, scope: "read" }

      assert_response :success
      assert_equal "read", response.parsed_body["scope"]
    end

    test "confidential app consent page has no checkboxes" do
      get oauth_authorization_path, params: { client_id: @application.uid, redirect_uri: REDIRECT, response_type: "code" }

      assert_response :success
      assert_includes response.body, "Partner"
      assert_no_match(/name="scopes\[\]"/, response.body)
    end
  end
end
