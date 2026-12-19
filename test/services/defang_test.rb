# frozen_string_literal: true

require "test_helper"

class DefangTest < ActiveSupport::TestCase
  test "a domain gets a bracketed dot for every dot" do
    assert_equal "login[.]evil-bank[.]com", Defang.value("domain", "login.evil-bank.com")
  end

  test "a url changes its scheme and the dots of its host only" do
    assert_equal "hxxps://evil[.]example[.]com/wp/login.php?a=b.c",
                 Defang.value("url", "https://evil.example.com/wp/login.php?a=b.c")
    assert_equal "hxxp://evil[.]example[.]com:8080", Defang.value("url", "http://evil.example.com:8080")
  end

  test "a url with user info defangs the whole authority" do
    assert_equal "hxxps://paypal[.]com@evil[.]example/", Defang.value("url", "https://paypal.com@evil.example/")
  end

  test "a url without a scheme is defanged as a host" do
    assert_equal "evil[.]example/a", Defang.value("url", "evil.example/a")
  end

  test "an email keeps its local part and defangs its domain" do
    assert_equal "first.last@evil[.]example[.]com", Defang.value("email", "first.last@evil.example.com")
  end

  test "a phone number stays as it is" do
    assert_equal "+14155551234", Defang.value("phone_number", "+14155551234")
  end
end
