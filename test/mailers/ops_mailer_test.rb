# frozen_string_literal: true

require "test_helper"

class OpsMailerTest < ActionMailer::TestCase
  test "the new user notification names the user" do
    user = create_test_user
    html = OpsMailer.with(user: user).new_user_notification.html_part.body.to_s

    assert_includes html, user.email
    assert_includes html, user.username
  end

  test "the username conflict mail names the email and the username" do
    html = OpsMailer.with(email: "a@example.com", desired_username: "wanted").username_conflict.html_part.body.to_s

    assert_includes html, "a@example.com"
    assert_includes html, "wanted"
  end
end
