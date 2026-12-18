# frozen_string_literal: true

require "test_helper"

class AccessLevelTest < ActiveSupport::TestCase
  test "levels are ordered user, trusted, admin, superadmin, owner" do
    assert_equal %w[user trusted admin superadmin owner],
                 AccessLevel::NAMES.map { |name| AccessLevel[name] }.sort.map(&:to_s)
    assert AccessLevel[:admin] > :trusted
    assert AccessLevel[:admin].at_least?(:admin)
    assert_not AccessLevel[:admin].at_least?(:superadmin)
  end

  test "an unknown level is an error" do
    assert_raises(ArgumentError) { AccessLevel[:root] }
  end

  test "admins manage the levels below them but not their peers" do
    admin = AccessLevel[:admin]

    assert admin.manages?(AccessLevel[:trusted])
    assert_not admin.manages?(AccessLevel[:admin])
    assert_not admin.manages?(AccessLevel[:owner])
  end

  test "superadmins and owners also manage their peers" do
    assert AccessLevel[:superadmin].manages?(AccessLevel[:superadmin])
    assert_not AccessLevel[:superadmin].manages?(AccessLevel[:owner])
    assert AccessLevel[:owner].manages?(AccessLevel[:owner])
  end

  test "levels below admin manage nobody" do
    assert_not AccessLevel[:trusted].manages?(AccessLevel[:user])
  end
end
