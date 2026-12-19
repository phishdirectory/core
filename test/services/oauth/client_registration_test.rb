# frozen_string_literal: true

require "test_helper"

class Oauth::ClientRegistrationTest < ActiveSupport::TestCase
  test "attributes make a dynamic public client with the mcp scopes" do
    attributes = Oauth::ClientRegistration.new(redirect_uris: [ "https://claude.ai/cb" ], client_name: "  Claude  ").attributes

    assert_equal "Claude", attributes[:name]
    assert_equal "https://claude.ai/cb", attributes[:redirect_uri]
    assert_equal McpTools::Scopes::NAMES.join(" "), attributes[:scopes]
    assert_equal false, attributes[:confidential]
    assert_equal true, attributes[:dynamic]
  end

  test "a long name is cut" do
    attributes = Oauth::ClientRegistration.new(redirect_uris: [ "https://claude.ai/cb" ], client_name: "x" * 500).attributes

    assert_equal Oauth::ClientRegistration::NAME_MAX_LENGTH, attributes[:name].length
  end

  test "bad redirect uris raise with the rfc code" do
    error = assert_raises(Oauth::InvalidClientMetadataError) do
      Oauth::ClientRegistration.new(redirect_uris: [ "http://example.com/cb" ]).attributes
    end

    assert_equal "invalid_redirect_uri", error.code
  end

  test "call stores the application with no secret" do
    application = Oauth::ClientRegistration.new(redirect_uris: [ "https://claude.ai/cb" ]).call

    assert application.persisted?
    assert_nil application.reload.secret
  end
end
