# frozen_string_literal: true

require "test_helper"

class UserAccessTest < ActiveSupport::TestCase
  test "the predicates follow the ladder" do
    superadmin = create_test_user(access_level: :superadmin)

    assert superadmin.trusted?
    assert superadmin.admin?
    assert superadmin.superadmin?
    assert_not superadmin.owner?
  end

  test "pretend_is_not_admin makes a user act as a plain user" do
    owner = create_test_user(access_level: :owner, pretend_is_not_admin: true)

    assert_not owner.trusted?
    assert_not owner.at_least?(:admin)
    assert_not owner.can_impersonate?
  end

  test "a user who cannot sign in acts as a plain user" do
    admin = create_test_user(access_level: :admin)
    admin.suspend!

    assert_not admin.admin?
  end

  test "a target's own pretend flag does not make them manageable" do
    admin = create_test_user(access_level: :admin)
    owner = create_test_user(access_level: :owner, pretend_is_not_admin: true)

    assert_not owner.viewable_by?(admin)
    assert_not owner.impersonatable_by?(admin)
  end

  test "a pretending admin cannot manage anyone" do
    admin = create_test_user(access_level: :superadmin, pretend_is_not_admin: true)
    user = create_test_user

    assert_not user.viewable_by?(admin)
  end

  test "users can always view themselves but never impersonate themselves" do
    owner = create_test_user(access_level: :owner)

    assert owner.viewable_by?(owner)
    assert_not owner.impersonatable_by?(owner)
  end

  test "find_by_any_id! accepts a pd_id, a public id or a UUID" do
    user = create_test_user

    assert_equal user, User.find_by_any_id!(user.pd_id)
    assert_equal user, User.find_by_any_id!(user.pd_id.downcase)
    assert_equal user, User.find_by_any_id!(user.public_id)
    assert_equal user, User.find_by_any_id!(user.id)
  end

  test "a service role overrides the global level for that service" do
    user = create_test_user
    service = create_test_service
    other = create_test_service

    user.assign_service_role!(service, "admin")

    assert user.admin_for_service?(service)
    assert_not user.admin_for_service?(other)
    assert_equal "user", user.role_for_service(other)
  end

  test "assigning a second role for the same service replaces the first" do
    user = create_test_user
    service = create_test_service
    granter = create_test_user(access_level: :superadmin)

    user.assign_service_role!(service, "admin")
    user.assign_service_role!(service, "trusted", granted_by: granter)

    role = user.service_roles.sole
    assert_equal "trusted", role.role
    assert_equal granter, role.granted_by
  end

  test "a service role's public id is not mistaken for a user's" do
    user = create_test_user
    role = user.assign_service_role!(create_test_service, "admin") && user.service_roles.sole

    assert_not role.public_id.start_with?("usr_")
  end
end
