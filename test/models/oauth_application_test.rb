# frozen_string_literal: true

require "test_helper"

class OauthApplicationTest < ActiveSupport::TestCase
  test "a public application can have no secret" do
    app = Doorkeeper::Application.create!(name: "Pub", redirect_uri: "https://example.com/cb",
                                          confidential: false, dynamic: true)
    app.update_column(:secret, nil)

    assert_nil app.reload.secret
  end

  test "applications are not dynamic by default" do
    app = Doorkeeper::Application.create!(name: "Conf", redirect_uri: "https://example.com/cb")

    assert_not app.dynamic?
  end

  test "an access grant stores a pkce challenge" do
    assert_includes Doorkeeper::AccessGrant.column_names, "code_challenge"
    assert_includes Doorkeeper::AccessGrant.column_names, "code_challenge_method"
  end

  test "only a dynamic application can list an mcp scope" do
    app = Doorkeeper::Application.new(name: "Partner", redirect_uri: "https://example.com/cb", scopes: "read check")
    assert_not app.valid?
    assert_includes app.errors[:scopes].join, "MCP"

    app.dynamic = true
    app.confidential = false
    app.scopes = "check cases"
    assert app.valid?
  end
end
