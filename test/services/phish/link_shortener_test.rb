# frozen_string_literal: true

require "test_helper"

class Phish::LinkShortenerTest < ActiveSupport::TestCase
  def redirect(from, to, status: 301)
    stub_request(:get, from).to_return(status: status, headers: { "Location" => to })
  end

  # ===========================================
  # Detection
  # ===========================================

  test "knows the common shorteners" do
    %w[
      https://bit.ly/abc https://t.co/abc https://tinyurl.com/abc https://ow.ly/abc
      https://is.gd/abc https://cutt.ly/abc https://rebrand.ly/abc https://www.bit.ly/abc
    ].each do |url|
      assert Phish::LinkShortener.shortened?(url), "#{url} should count as shortened"
    end
  end

  test "does not count other sites, or sites that only end like a shortener" do
    %w[https://example.com/abc https://notbit.ly/abc https://bit.ly.evil.test/abc not-a-url].each do |url|
      assert_not Phish::LinkShortener.shortened?(url), "#{url} should not count as shortened"
    end
  end

  # ===========================================
  # Expansion
  # ===========================================

  test "expands a bit.ly link to where it leads" do
    redirect("https://bit.ly/abc", "https://evil.test/login")

    expansion = Phish::LinkShortener.expand("https://bit.ly/abc")

    assert expansion.expanded?
    assert_equal "https://evil.test/login", expansion.destination
    assert_nil expansion.error
  end

  test "follows a t.co link through a second shortener, and does not fetch the destination" do
    redirect("https://t.co/abc", "https://tinyurl.com/xyz")
    redirect("https://tinyurl.com/xyz", "https://evil.test/login", status: 302)
    destination = stub_request(:get, "https://evil.test/login")

    expansion = Phish::LinkShortener.expand("https://t.co/abc")

    assert_equal "https://evil.test/login", expansion.destination
    assert_equal %w[https://t.co/abc https://tinyurl.com/xyz https://evil.test/login], expansion.hops
    assert_not_requested destination
  end

  test "resolves a relative Location against the link" do
    redirect("https://bit.ly/abc", "/other")
    redirect("https://bit.ly/other", "https://evil.test/")

    assert_equal "https://evil.test/", Phish::LinkShortener.expand("https://bit.ly/abc").destination
  end

  test "reads the destination from a tinyurl preview page" do
    redirect("https://tinyurl.com/google", "https://tinyurl.com/preview/google", status: 302)
    stub_request(:get, "https://tinyurl.com/preview/google")
      .to_return(status: 200, body: '<p>Leads to <a id="long-link" href="https://evil.test/login">here</a></p>')

    assert_equal "https://evil.test/login", Phish::LinkShortener.expand("https://tinyurl.com/google").destination
  end

  test "reads the preview page of a www.tinyurl.com link too" do
    redirect("https://www.tinyurl.com/google", "https://tinyurl.com/preview/google", status: 302)
    stub_request(:get, "https://tinyurl.com/preview/google")
      .to_return(status: 200, body: '<a id="long-link" href="https://evil.test/">here</a>')

    assert_equal "https://evil.test/", Phish::LinkShortener.expand("https://www.tinyurl.com/google").destination
  end

  test "expands a Location with raw UTF-8 and spaces in it" do
    stub_request(:get, "https://bit.ly/abc")
      .to_return(status: 301, headers: { "Location" => "https://evil.test/caf\u00e9 login" })

    assert_equal "https://evil.test/caf%C3%A9%20login", Phish::LinkShortener.expand("https://bit.ly/abc").destination
  end

  test "gives up when the shorteners take too long in total" do
    redirect("https://bit.ly/a", "https://tinyurl.com/b")
    shortener = Phish::LinkShortener.new
    clock = [ 0, 0, 0, 0, Phish::LinkShortener::DEADLINE + 1 ]

    expansion = shortener.stub(:now, -> { clock.shift || 100 }) { shortener.expand("https://bit.ly/a") }

    assert_not expansion.expanded?
    assert_match "gave up", expansion.error
    assert_equal %w[https://bit.ly/a https://tinyurl.com/b], expansion.hops
  end

  test "expands a Location with a pipe, braces and a stray percent sign" do
    stub_request(:get, "https://bit.ly/abc")
      .to_return(status: 301, headers: { "Location" => "https://evil.test/a|b/{x}/100%off?q=%41" })

    assert_equal "https://evil.test/a%7Cb/%7Bx%7D/100%25off?q=%41", Phish::LinkShortener.expand("https://bit.ly/abc").destination
  end

  test "every seeded link shortener contact names its host, and the host is known" do
    require Rails.root.join("db/seeds/abuse_contacts")
    seeded = Seeds::AbuseContacts::CONTACTS.select { |contact| Phish::LinkShortener.shortener?(contact[:name]) }

    assert seeded.size > 20
    seeded.each do |contact|
      assert_includes Array(contact[:hostname_patterns]), contact[:name].downcase, "#{contact[:name]} needs a hostname pattern"
    end
  end

  test "a link that does not redirect has no destination" do
    stub_request(:get, "https://bit.ly/gone").to_return(status: 404)

    expansion = Phish::LinkShortener.expand("https://bit.ly/gone")

    assert_not expansion.expanded?
    assert_match "did not redirect", expansion.error
  end

  test "stops at a redirect loop" do
    redirect("https://bit.ly/a", "https://tinyurl.com/b")
    redirect("https://tinyurl.com/b", "https://bit.ly/a")

    expansion = Phish::LinkShortener.expand("https://bit.ly/a")

    assert_not expansion.expanded?
    assert_match "redirect loop", expansion.error
  end

  test "stops after too many redirects" do
    (1..10).each { |n| redirect("https://bit.ly/#{n}", "https://bit.ly/#{n + 1}") }

    expansion = Phish::LinkShortener.expand("https://bit.ly/1")

    assert_not expansion.expanded?
    assert_match "more than", expansion.error
  end

  test "an unreachable shortener is a failed expansion, not an error" do
    stub_request(:get, "https://bit.ly/abc").to_timeout

    expansion = Phish::LinkShortener.expand("https://bit.ly/abc")

    assert_not expansion.expanded?
    assert_match "could not fetch", expansion.error
  end

  test "refuses a shortener that resolves to an internal address" do
    request = stub_request(:get, "https://bit.ly/abc")

    expansion = WebhookAddressPolicy.stub(:internal?, true) { Phish::LinkShortener.expand("https://bit.ly/abc") }

    assert_not expansion.expanded?
    assert_match "internal address", expansion.error
    assert_not_requested request
  end

  test "ignores a redirect to a scheme that is not http" do
    redirect("https://bit.ly/abc", "javascript:alert(1)")

    assert_not Phish::LinkShortener.expand("https://bit.ly/abc").expanded?
  end
end
