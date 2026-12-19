# frozen_string_literal: true

require "test_helper"

class Report::ObservableExtractorTest < ActiveSupport::TestCase
  def extract(text, **options) = Report::ObservableExtractor.call(text, **options)

  test "finds urls, emails, phone numbers and bare domains" do
    found = extract(<<~TEXT)
      Got a text from +14155551234 with <https://evil.example/login.php?id=1>.
      They mail from support@paypa1-help.com and also use secure-bank-login.net.
    TEXT

    assert_equal [
      { "kind" => "url", "value" => "https://evil.example/login.php?id=1" },
      { "kind" => "email", "value" => "support@paypa1-help.com" },
      { "kind" => "phone_number", "value" => "+14155551234" },
      { "kind" => "domain", "value" => "secure-bank-login.net" }
    ], found
  end

  test "refangs defanged values" do
    found = extract("hxxps://evil[.]example/a and evil-two[.]com and bad[@]evil-three[.]com")

    assert_includes found, { "kind" => "url", "value" => "https://evil.example/a" }
    assert_includes found, { "kind" => "domain", "value" => "evil-two.com" }
    assert_includes found, { "kind" => "email", "value" => "bad@evil-three.com" }
  end

  test "does not count the host of a url or an email again as a domain" do
    found = extract("https://evil.example/x, ceo@evil-mail.example")

    assert_equal %w[url email], found.map { |entry| entry["kind"] }
  end

  test "drops punctuation after a link" do
    assert_equal [ { "kind" => "url", "value" => "https://evil.example/path" } ], extract("See https://evil.example/path).")
  end

  test "drops duplicates and stops at the limit" do
    text = ([ "evil.example" ] * 3 + (1..20).map { |i| "evil-#{i}.example" }).join(" ")

    found = extract(text)

    assert_equal 10, found.size
    assert_equal 1, found.count { |entry| entry["value"] == "evil.example" }
  end

  test "does not take a path piece after a slash as a domain" do
    found = extract("It was at evil.example/files/invoice.example.com and then /home/user.example.net")

    assert_equal [ "evil.example" ], found.map { |entry| entry["value"] }
  end

  test "does not take a file name as a domain" do
    names = %w[login.php index.html page.htm app.js site.css invoice.pdf logo.png photo.jpg photo.jpeg
               anim.gif notes.txt data.json feed.xml files.zip setup.exe default.aspx default.asp page.jsp]

    assert_empty extract("Open #{names.join(" ")} now")
    assert_equal [ "evil-bank.com" ], extract("Open INVOICE.PDF from evil-bank.com").map { |entry| entry["value"] }
  end

  test "finds nothing in plain words" do
    assert_empty extract("I got a weird call, e.g. somebody asked for my password.")
  end
end
