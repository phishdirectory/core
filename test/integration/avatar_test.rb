# frozen_string_literal: true

require "test_helper"

class AvatarTest < ActionDispatch::IntegrationTest
  test "a user without a photo gets an initials SVG at the variant's size" do
    user = create_test_user(first_name: "Ada", last_name: "Lovelace")

    get "/u/#{user.pd_id}/avatar/medium"

    assert_response :success
    assert_equal "image/svg+xml", response.media_type
    assert_includes response.body, 'width="200"'
    assert_includes response.body, ">AL</text>"
  end

  test "an unknown variant falls back to the thumbnail" do
    user = create_test_user

    get "/u/#{user.pd_id}/initials/huge"

    assert_response :success
    assert_includes response.body, 'width="100"'
  end

  test "initials are escaped in the SVG" do
    assert_includes InitialsAvatarService.generate("<&"), "&lt;&amp;"
  end
end
