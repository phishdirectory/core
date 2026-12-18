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

  test "a user who cannot sign in acts as a plain user" do
    admin = create_test_user(access_level: :admin)
    admin.suspend!

    assert_not admin.admin?
  end

  test "an owner who pretends not to be admin acts as a plain user" do
    owner = create_test_user(access_level: :owner, pretend_is_not_admin: true)
    user = create_test_user

    assert_not owner.trusted?
    assert_not owner.admin?
    assert_not owner.owner?
    assert_not user.manageable_by?(owner)
  end

  test "a suspended admin cannot manage anyone" do
    admin = create_test_user(access_level: :superadmin)
    user = create_test_user
    admin.suspend!

    assert_not user.viewable_by?(admin)
  end

  test "users can always view themselves but never manage themselves" do
    owner = create_test_user(access_level: :owner)
    superadmin = create_test_user(access_level: :superadmin)

    assert owner.viewable_by?(owner)
    assert_not owner.manageable_by?(owner)
    assert_not superadmin.manageable_by?(superadmin)
    assert create_test_user(access_level: :superadmin).manageable_by?(superadmin)
  end

  test "find_by_any_id! accepts a pd_id, a public id or a UUID" do
    user = create_test_user

    assert_equal user, User.find_by_any_id!(user.pd_id)
    assert_equal user, User.find_by_any_id!(user.pd_id.downcase)
    assert_equal user, User.find_by_any_id!(user.public_id)
    assert_equal user, User.find_by_any_id!(user.id)
  end

  test "find_by_any_id! finds a pd_id stored with lowercase letters" do
    user = create_test_user(pd_id: "PDU1abcDEF2")

    assert_equal user, User.find_by_any_id!("PDU1abcDEF2")
    assert_equal user, User.find_by_any_id!("PDU1ABCDEF2")
    assert_equal user, User.find_by_any_id!("pdu1abcdef2")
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
