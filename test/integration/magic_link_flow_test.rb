# frozen_string_literal: true

require "test_helper"

class MagicLinkFlowTest < ActionDispatch::IntegrationTest
  test "user can request magic link" do
    user = create_test_user

    perform_enqueued_jobs { post login_path, params: { email: user.email } }

    assert_redirected_to login_path
    follow_redirect!
    assert_response :success

    user.reload
    assert_not_nil user.magic_link_token_digest
    assert_not_nil user.magic_link_expires_at
    assert user.magic_link_expires_at > Time.current
  end

  test "user can login with valid magic link" do
    user = create_test_user
    token = user.issue_token!(:magic_link)

    get magic_link_login_path(token: token)

    assert_redirected_to dashboard_root_path
    follow_redirect!
    assert_response :success

    user.reload
    assert user.magic_link_used_at.present?
    assert_not user.token_valid?(:magic_link)
    assert user.email_verified?, "following the link verifies the address"
  end

  test "expired magic link is rejected" do
    user = create_test_user
    token = user.issue_token!(:magic_link)
    user.update!(magic_link_expires_at: 1.hour.ago)

    get magic_link_login_path(token: token)

    assert_redirected_to login_path
    follow_redirect!
    assert_match(/expired|invalid/i, flash[:alert])
  end

  test "invalid magic link is rejected" do
    get magic_link_login_path(token: "invalid-token")

    assert_redirected_to login_path
  end

  test "user can logout" do
    user = create_test_user
    token = user.issue_token!(:magic_link)
    get magic_link_login_path(token: token)

    delete logout_path

    assert_redirected_to root_path
  end

  test "requesting a link gives one answer for every account state" do
    active = create_test_user
    suspended = create_test_user.tap(&:suspend!)

    notices = []
    assert_enqueued_jobs 1, only: ActionMailer::MailDeliveryJob do
      [ active.email, suspended.email, "nobody-#{SecureRandom.hex(4)}@example.com" ].each do |email|
        post login_path, params: { email: email }
        assert_redirected_to login_path
        notices << flash[:notice]
      end
    end

    assert_equal 1, notices.uniq.size
  end

  test "password sign in gives one answer for every failure" do
    password = "Str0ng-Passw0rd!"
    with_password = create_test_user(password: password, password_confirmation: password)
    suspended = create_test_user(password: password, password_confirmation: password).tap(&:suspend!)
    without_password = create_test_user

    alerts = [
      [ with_password.email, "Wr0ng-Passw0rd!" ],
      [ suspended.email, password ],
      [ without_password.email, password ],
      [ "nobody-#{SecureRandom.hex(4)}@example.com", password ]
    ].map do |email, attempt|
      post password_login_path, params: { email: email, password: attempt }
      assert_response :unprocessable_entity
      flash[:alert]
    end

    assert_equal [ "Invalid email or password." ], alerts.uniq

    post password_login_path, params: { email: with_password.email, password: password }
    assert_redirected_to dashboard_root_path
  end
end
