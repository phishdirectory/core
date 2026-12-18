# frozen_string_literal: true

require "test_helper"

# The forgot-password routes had no views, so GET returned 204 and a blank
# page. These tests walk the whole flow through the pages.
class PasswordResetFlowTest < ActionDispatch::IntegrationTest
  NEW_PASSWORD = "N3w-Passw0rd!"

  setup do
    @user = create_test_user(password: "Old-Passw0rd!", password_confirmation: "Old-Passw0rd!")
  end

  test "the forgot password page shows the request form" do
    get forgot_password_path

    assert_response :success
    assert_select "h1", "Reset your password"
    assert_select "form[action='#{forgot_password_path}'] input[name='email']"
  end

  test "a blank email shows the form again with an error" do
    post forgot_password_path, params: { email: "" }

    assert_response :unprocessable_entity
    assert_select "form[action='#{forgot_password_path}']"
    assert_includes response.body, "Please enter your email address."
  end

  test "requesting a reset sends the mail and goes back to sign in" do
    assert_enqueued_emails 1 do
      post forgot_password_path, params: { email: @user.email }
    end

    assert_redirected_to login_path
  end

  test "the reset link shows the new password form" do
    token = @user.issue_token!(:password_reset)

    get reset_password_path(token: token)

    assert_response :success
    assert_select "h1", "Choose a new password"
    assert_select "form[action='#{reset_password_path(token: token)}'] input[name='password']"
    assert_select "input[name='password_confirmation']"
  end

  test "a new password from the form signs in" do
    token = @user.issue_token!(:password_reset)

    patch reset_password_path(token: token),
          params: { password: NEW_PASSWORD, password_confirmation: NEW_PASSWORD }

    assert_redirected_to login_path
    assert @user.reload.authenticate(NEW_PASSWORD)
  end

  test "a weak password shows the form again with the error" do
    token = @user.issue_token!(:password_reset)

    patch reset_password_path(token: token), params: { password: "weak", password_confirmation: "weak" }

    assert_response :unprocessable_entity
    assert_select "form[action='#{reset_password_path(token: token)}']"
    assert_includes response.body, "must include uppercase"
    assert @user.reload.token_valid?(:password_reset), "a failed attempt does not spend the token"
  end

  test "an expired link goes back to the request form" do
    token = @user.issue_token!(:password_reset)
    @user.update_columns(password_reset_expires_at: 1.minute.ago)

    get reset_password_path(token: token)

    assert_redirected_to forgot_password_path
  end

  test "a used link cannot set the password again" do
    token = @user.issue_token!(:password_reset)
    patch reset_password_path(token: token),
          params: { password: NEW_PASSWORD, password_confirmation: NEW_PASSWORD }

    patch reset_password_path(token: token),
          params: { password: "Other-Passw0rd!", password_confirmation: "Other-Passw0rd!" }

    assert_redirected_to forgot_password_path
    assert @user.reload.authenticate(NEW_PASSWORD)
  end

  test "a mismatched confirmation shows the form again and keeps the link" do
    token = @user.issue_token!(:password_reset)

    patch reset_password_path(token: token),
          params: { password: NEW_PASSWORD, password_confirmation: "Other-Passw0rd!" }

    assert_response :unprocessable_entity
    assert_includes response.body, "match"
    assert @user.reload.token_valid?(:password_reset)
  end

  test "the reset token is not stored in analytics or sent as a referrer" do
    token = @user.issue_token!(:password_reset)
    # Ahoy ignores the default test user agent as a bot.
    browser = { "User-Agent" => "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36" }

    get forgot_password_path, headers: browser
    assert Ahoy::Visit.exists?, "other pages still record a visit"
    Ahoy::Visit.delete_all
    cookies.delete("ahoy_visit")

    get reset_password_path(token: token), headers: browser

    assert_equal "no-referrer", response.headers["Referrer-Policy"]
    assert_equal "no-store", response.headers["Cache-Control"]
    assert_not Ahoy::Visit.where("landing_page LIKE ?", "%#{token}%").exists?
  end

  test "an invalid link goes back to the request form" do
    get reset_password_path(token: "not-a-token")

    assert_redirected_to forgot_password_path
  end
end
