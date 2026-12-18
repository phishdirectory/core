# frozen_string_literal: true

require "test_helper"

class IdentityMaintenanceJobsTest < ActiveJob::TestCase
  test "session cleanup signs out expired sessions and deletes old signed-out ones" do
    user = create_test_user
    expired = User::Session.create_for_user(user)
    expired.update_columns(expiration_at: 1.minute.ago)
    old = User::Session.create_for_user(user)
    old.update_columns(signed_out_at: 31.days.ago)
    live = User::Session.create_for_user(user)

    counts = SessionCleanupJob.perform_now

    assert_equal({ expired: 1, old: 1 }, counts)
    assert expired.reload.signed_out_at.present?
    assert_not User::Session.exists?(old.id)
    assert live.reload.active?
  end

  test "the unverified cleanup deactivates stale unverified accounts only" do
    stale = create_test_user
    stale.update_columns(created_at: 8.days.ago)
    fresh = create_test_user
    verified = create_test_user
    verified.update_columns(created_at: 8.days.ago, email_verified: true)

    assert_equal 1, CleanupUnverifiedAccountsJob.perform_now

    assert stale.reload.deactivated?
    assert fresh.reload.active?
    assert verified.reload.active?
  end

  test "the heartbeat counts recently seen users from their sessions" do
    User::Session.create_for_user(create_test_user).touch_last_seen!

    assert_nothing_raised { HeartbeatJob.perform_now }
    assert_equal 1, User.last_seen_within(24.hours.ago).count
  end

  test "the beta group puts a user in the same bucket every time" do
    user = create_test_user
    group = Flipper.group(:beta_users)

    results = 3.times.map { group.match?(Flipper::Types::Actor.new(user), nil) }

    assert_equal 1, results.uniq.size
    assert_equal Zlib.crc32(user.pd_id) % 100 < 10, results.first
  end
end
