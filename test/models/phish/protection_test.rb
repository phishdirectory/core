# frozen_string_literal: true

require "test_helper"

class Phish::ProtectionTest < ActiveSupport::TestCase
  setup do
    @admin = create_test_user(access_level: :admin)
  end

  def protect(value, type: "Phish::Domain")
    Phish::Protection.create!(protectable_type: type, protectable_value: value, protected_by: @admin)
  end

  test "search matches part of the value, ignoring case" do
    kept = protect("search-bank-#{SecureRandom.hex(3)}.com")
    protect("unrelated-#{SecureRandom.hex(3)}.com")

    assert_equal [ kept ], Phish::Protection.search("SEARCH-BANK").to_a
    assert_empty Phish::Protection.search("%")
  end

  test "a change makes a version with the author" do
    protection = PaperTrail.request(whodunnit: "pd_admin") { protect("versioned-#{SecureRandom.hex(3)}.com") }
    PaperTrail.request(whodunnit: "pd_admin") { protection.discard }

    assert_equal %w[create update], protection.versions.map(&:event)
    assert_equal %w[pd_admin pd_admin], protection.versions.map(&:whodunnit)
  end

  test "discard! makes a version with the author" do
    protection = protect("discarded-#{SecureRandom.hex(3)}.com")
    PaperTrail.request(whodunnit: "pd_admin") { protection.discard! }

    assert protection.reload.discarded?
    assert_equal %w[create update], protection.versions.map(&:event)
    assert_equal "pd_admin", protection.versions.last.whodunnit
  end
end
