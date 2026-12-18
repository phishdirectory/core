# frozen_string_literal: true

require "test_helper"

# Each mail must still carry its action link and the logo after a restyle.
class UserMailerTest < ActionMailer::TestCase
  setup do
    @user = create_test_user
  end

  test "the magic link mail has the link in the button, the fallback and the text part" do
    mail = UserMailer.with(user: @user).magic_link
    html = mail.html_part.body.to_s

    assert_operator html.scan(%r{/auth/magic_link/[A-Za-z0-9_-]+}).size, :>=, 2
    assert_includes html, "/logo-mark.png"
    assert_match %r{/auth/magic_link/}, mail.text_part.body.to_s
  end

  test "the password reset mail has the reset link" do
    html = UserMailer.with(user: @user).password_reset.html_part.body.to_s

    assert_match %r{/auth/password/reset/[A-Za-z0-9_-]+}, html
    assert_includes html, "/logo-mark.png"
  end

  test "the confirmation mail has the confirmation link" do
    html = UserMailer.with(user: @user).email_confirmation.html_part.body.to_s

    assert_match %r{/auth/confirm/[A-Za-z0-9_-]+}, html
  end

  test "the welcome mail has the dashboard button" do
    html = UserMailer.with(user: @user).welcome.html_part.body.to_s

    assert_includes html, "Go to dashboard"
    assert_includes html, "/logo-mark.png"
  end
end
