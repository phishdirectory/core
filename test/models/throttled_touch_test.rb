# frozen_string_literal: true

require "test_helper"

class ThrottledTouchTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user
  end

  test "a session records a visit at most once per interval" do
    session = User::Session.create_for_user(@user)

    User::Session.authenticate(session.session_token)
    first = session.reload.last_seen_at
    assert_not_nil first

    travel 1.minute do
      User::Session.authenticate(session.session_token)
      assert_equal first.to_f, session.reload.last_seen_at.to_f
    end

    travel ThrottledTouch::INTERVAL + 1.minute do
      User::Session.authenticate(session.session_token)
      assert session.reload.last_seen_at > first
    end
  end

  test "finding an active session does not record a visit" do
    session = User::Session.create_for_user(@user)

    assert_equal session, User::Session.find_active(session.session_token)
    assert_nil session.reload.last_seen_at
  end

  test "an API key records its use at most once per interval" do
    key = @user.user_api_keys.create!(name: "Test Key")

    UserApiKey.authenticate(key.plaintext_key)
    first = key.reload.last_used_at
    assert_not_nil first

    travel 1.minute do
      UserApiKey.authenticate(key.plaintext_key)
      assert_equal first.to_f, key.reload.last_used_at.to_f
    end

    travel ThrottledTouch::INTERVAL + 1.minute do
      UserApiKey.authenticate(key.plaintext_key)
      assert key.reload.last_used_at > first
    end
  end

  test "a touch leaves no paper trail version" do
    assert_no_difference -> { @user.versions.count } do
      @user.touch_api_activity
    end
    assert_not_nil @user.reload.last_api_activity_at
  end
end
