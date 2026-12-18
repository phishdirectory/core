# frozen_string_literal: true

require "test_helper"

# Blazer runs arbitrary SQL against the primary database. Gated at plain admin,
# it walked around every application-level check: reading credentials straight
# out of the tables, and issuing service keys, which is supposed to require
# superadmin.
class AdminAccessControlTest < ActionDispatch::IntegrationTest
  PRIVILEGED_MOUNTS = %w[
    /admin/blazer
    /admin/flipper
    /admin/jobs
    /admin/pghero
    /admin/console_audits
  ].freeze

  test "a plain admin cannot reach the privileged engines" do
    sign_in(create_test_user(access_level: :admin))

    PRIVILEGED_MOUNTS.each do |path|
      get path
      assert_response :not_found, "#{path} should not resolve for a plain admin"
    end
  end

  test "a regular user cannot reach them either" do
    sign_in(create_test_user)

    PRIVILEGED_MOUNTS.each do |path|
      get path
      assert_response :not_found
    end
  end

  test "a superadmin can reach them" do
    sign_in(create_test_user(access_level: :superadmin))

    # Blazer is the one that matters most; it is also the one that boots
    # cleanly without extra fixtures.
    get "/admin/blazer"

    assert_not_equal 404, response.status,
                     "superadmin must still be able to get in"
  end

  test "the ordinary admin screens are still open to admins" do
    sign_in(create_test_user(access_level: :admin))

    get admin_users_path

    assert_response :success
  end

  test "a suspended admin with an open session loses the admin screens" do
    admin = create_test_user(access_level: :admin)
    sign_in(admin)
    admin.suspend!

    get admin_users_path

    assert_redirected_to root_path
  end

  test "only a superadmin can promote a user" do
    target = create_test_user
    sign_in(create_test_user(access_level: :admin))

    post make_admin_admin_user_path(target)

    assert_equal "user", target.reload.access_level
  end

  test "a superadmin can promote a user" do
    target = create_test_user
    sign_in(create_test_user(access_level: :superadmin))

    post make_admin_admin_user_path(target)

    assert_equal "admin", target.reload.access_level
  end

  test "the admin user page is reachable by pd_id" do
    target = create_test_user
    sign_in(create_test_user(access_level: :admin))

    get admin_user_path(target.pd_id)

    assert_response :success
  end

  test "an impersonated non-admin can still stop impersonating" do
    admin = create_test_user(access_level: :admin)
    target = create_test_user
    sign_in(admin)

    post impersonate_admin_user_path(target)
    delete admin_stop_impersonating_path

    assert_redirected_to admin_root_path
  end

  test "an admin cannot change their own account" do
    superadmin = create_test_user(access_level: :superadmin)
    sign_in(superadmin)

    post suspend_admin_user_path(superadmin)
    post lock_admin_user_path(superadmin)
    patch admin_user_path(superadmin), params: { user: { access_level: "owner" } }
    delete admin_user_path(superadmin)

    superadmin.reload
    assert superadmin.active?
    assert_not superadmin.locked?
    assert_equal "superadmin", superadmin.access_level
    assert_not superadmin.discarded?
    assert_redirected_to admin_users_path
  end

  test "an admin can still change another account" do
    target = create_test_user
    sign_in(create_test_user(access_level: :admin))

    post suspend_admin_user_path(target)

    assert target.reload.suspended?
  end
end
