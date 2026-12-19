# frozen_string_literal: true

require "test_helper"

# MCP clients that run in a browser (claude.ai) call the OAuth endpoints from
# another origin, without cookies.
class OauthCorsTest < ActionDispatch::IntegrationTest
  %w[/oauth/token /oauth/register /oauth/revoke /.well-known/oauth-authorization-server /mcp].each do |path|
    test "a preflight to #{path} from claude.ai is allowed for any origin" do
      process :options, path, headers: { "Origin" => "https://claude.ai", "Access-Control-Request-Method" => "POST",
                                         "Access-Control-Request-Headers" => "content-type, authorization" }

      assert_equal "*", response.headers["Access-Control-Allow-Origin"]
      assert_nil response.headers["Access-Control-Allow-Credentials"]
    end
  end

  test "a response exposes the mcp headers" do
    get "/.well-known/oauth-authorization-server", headers: { "Origin" => "https://claude.ai" }

    assert_equal "*", response.headers["Access-Control-Allow-Origin"]
    exposed = response.headers["Access-Control-Expose-Headers"].to_s.downcase
    assert_includes exposed, "www-authenticate"
    assert_includes exposed, "mcp-protocol-version"
  end

  test "the authorize page gets no cross-origin access" do
    get "/oauth/authorize", headers: { "Origin" => "https://claude.ai" }

    assert_nil response.headers["Access-Control-Allow-Origin"]
  end
end
