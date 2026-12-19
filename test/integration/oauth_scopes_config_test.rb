# frozen_string_literal: true

require "test_helper"

# config/initializers/doorkeeper.rb lists the MCP scopes as literals, because
# an initializer cannot load McpTools::Scopes. This test keeps them in step.
class OauthScopesConfigTest < ActiveSupport::TestCase
  test "doorkeeper optional scopes hold every mcp scope" do
    assert_equal (%w[write admin] + McpTools::Scopes::NAMES).sort,
                 Doorkeeper.config.optional_scopes.to_a.sort
  end

  test "default scope stays read" do
    assert_equal %w[read], Doorkeeper.config.default_scopes.to_a
  end

  test "pkce is s256 only and forced for public clients" do
    assert_equal %w[S256], Doorkeeper.config.pkce_code_challenge_methods
    assert Doorkeeper.config.force_pkce?
  end

  test "loopback redirects may use http, other hosts may not" do
    check = Doorkeeper.config.force_ssl_in_redirect_uri

    assert_not check.call(URI("http://localhost:8765/cb"))
    assert check.call(URI("http://example.com/cb"))
  end
end
