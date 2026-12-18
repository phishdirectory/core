# frozen_string_literal: true

require "test_helper"

class Phish::ServiceFactoryTest < ActiveSupport::TestCase
  test "every vendor has a display name" do
    assert_equal Phish::ServiceFactory::SERVICES.keys.sort, Phish::ServiceFactory::DISPLAY_NAMES.keys.sort
  end

  test "a vendor key gets the name the vendor writes" do
    assert_equal "IPQualityScore", Phish::ServiceFactory.display_name("ipqualityscore")
    assert_equal "Google Safe Browsing", Phish::ServiceFactory.display_name(:google_safe_browsing)
  end

  test "case and underscores do not make a second name for one vendor" do
    assert_equal "FishFish", Phish::ServiceFactory.display_name("fishfish")
    assert_equal "FishFish", Phish::ServiceFactory.display_name("FishFish")
  end

  test "an unknown key is titleized and a name written for people stays" do
    assert_equal "Some Feed", Phish::ServiceFactory.display_name("some_feed")
    assert_equal "TestSource", Phish::ServiceFactory.display_name("TestSource")
  end
end
