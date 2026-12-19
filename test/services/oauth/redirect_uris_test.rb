# frozen_string_literal: true

require "test_helper"

class Oauth::RedirectUrisTest < ActiveSupport::TestCase
  test "accepts https and loopback http" do
    assert_nil Oauth::RedirectUris.error_for(
      %w[https://claude.ai/cb http://localhost:3000/cb http://127.0.0.1:8080/cb http://[::1]/cb]
    )
  end

  test "refuses a list that is empty or not a list" do
    assert_includes Oauth::RedirectUris.error_for([]), "non-empty array"
    assert_includes Oauth::RedirectUris.error_for("https://claude.ai/cb"), "non-empty array"
  end

  test "refuses too many uris" do
    uris = Array.new(Oauth::RedirectUris::MAX_COUNT + 1) { |i| "https://example.com/#{i}" }

    assert_includes Oauth::RedirectUris.error_for(uris), "too many"
  end

  {
    "a value that is not a string" => [ 42, "must be a string" ],
    "a uri that is too long" => [ "https://example.com/#{'a' * 2_000}", "too long" ],
    "a relative uri" => [ "/callback", "must be absolute" ],
    "a fragment" => [ "https://example.com/cb#x", "fragment" ],
    "user info" => [ "https://user:pass@example.com/cb", "user info" ],
    "http on a public host" => [ "http://example.com/cb", "must use https" ],
    "a custom scheme" => [ "myapp://callback", "must use https" ],
    "a uri that does not parse" => [ "https://exa mple.com", "not a valid URI" ]
  }.each do |label, (value, message)|
    test "refuses #{label}" do
      assert_includes Oauth::RedirectUris.error_for([ value ]), message
    end
  end

  test "hosts lists each host once and skips a uri that does not parse" do
    assert_equal [ "a.example" ],
                 Oauth::RedirectUris.hosts("https://a.example/1\nhttps://a.example/2\nhttps://[bad")
  end

  test "loopback is true only for loopback hosts" do
    assert Oauth::RedirectUris.loopback?(URI("http://localhost:1/cb"))
    assert_not Oauth::RedirectUris.loopback?(URI("http://example.com/cb"))
  end
end
