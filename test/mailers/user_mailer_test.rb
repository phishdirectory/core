# frozen_string_literal: true

require "test_helper"

# Each mail must keep its action link in the button, the fallback link and the
# text part, and show the logo, after a restyle.
class UserMailerTest < ActionMailer::TestCase
  LOGO = "http://example.com/logo-mark.png"

  setup do
    @user = create_test_user
  end

  test "the magic link mail has its link in the button, the fallback and the text part" do
    assert_action_link UserMailer.with(user: @user).magic_link, %r{http://example\.com/auth/magic_link/[A-Za-z0-9_-]+}
  end

  test "the password reset mail has its link in the button, the fallback and the text part" do
    assert_action_link UserMailer.with(user: @user).password_reset, %r{http://example\.com/auth/password/reset/[A-Za-z0-9_-]+}
  end

  test "the confirmation mail has its link in the button, the fallback and the text part" do
    assert_action_link UserMailer.with(user: @user).email_confirmation, %r{http://example\.com/auth/confirm/[A-Za-z0-9_-]+}
  end

  test "the welcome mail links to the dashboard in the button and the text part" do
    mail = UserMailer.with(user: @user).welcome
    url = Rails.application.routes.url_helpers.dashboard_root_url(host: "example.com")

    assert_includes mail.html_part.body.to_s, %(href="#{url}")
    assert_includes mail.html_part.body.to_s, LOGO
    assert_includes mail.text_part.body.to_s, url
  end

  private

  def assert_action_link(mail, pattern)
    html = mail.html_part.body.to_s
    link = html[pattern]

    assert link, "no action link in the HTML part"
    assert_includes html, %(href="#{link}"), "the button does not link to the action"
    assert_operator html.scan(link).size, :>=, 2, "the fallback link is missing"
    assert_includes html, LOGO
    assert_includes mail.text_part.body.to_s, link
  end
end
