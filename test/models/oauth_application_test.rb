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
end
