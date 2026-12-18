# frozen_string_literal: true

require "test_helper"

class Phish::EmailTest < ActiveSupport::TestCase
  test "validates presence of email" do
    email = Phish::Email.new(email: nil)
    assert_not email.valid?
    assert_includes email.errors[:email], "can't be blank"
  end

  test "validates uniqueness of email" do
    Phish::Email.create!(email: "test@example.com")
    email = Phish::Email.new(email: "test@example.com")
    assert_not email.valid?
    assert_includes email.errors[:email], "has already been taken"
  end

  test "validates email format" do
    invalid_emails = [ "notanemail", "missing@tld", "@nodomain.com", "spaces in@email.com" ]

    invalid_emails.each do |addr|
      email = Phish::Email.new(email: addr)
      assert_not email.valid?, "Expected #{addr} to be invalid"
    end
  end

  test "normalizes email to lowercase" do
    email = Phish::Email.create!(email: "TEST@EXAMPLE.COM")
    assert_equal "test@example.com", email.email
  end

  test "extracts domain automatically" do
    email = Phish::Email.create!(email: "user@example.com")
    assert_equal "example.com", email.domain
  end

  test "generates public_id with eml prefix" do
    email = Phish::Email.create!(email: "test@example.com")
    assert email.public_id.start_with?("eml_")
  end

  test "validates reputation_score range" do
    email = Phish::Email.new(email: "test@example.com", reputation_score: 1.5)
    assert_not email.valid?

    email.reputation_score = -0.1
    assert_not email.valid?

    email.reputation_score = 0.5
    assert email.valid?
  end

  test "check status helpers work correctly" do
    email = Phish::Email.create!(email: "test@example.com")

    assert_not email.checked?
    assert email.needs_check?

    email.update!(last_checked_at: Time.current)
    assert email.checked?
    assert_not email.needs_check?

    email.update!(last_checked_at: 25.hours.ago)
    assert email.stale?
    assert email.needs_check?
  end

  test "touch_last_seen! updates last_seen_at" do
    email = Phish::Email.create!(email: "test@example.com")
    assert_nil email.last_seen_at

    email.touch_last_seen!
    assert_not_nil email.last_seen_at
    assert_in_delta Time.current, email.last_seen_at, 1.second
  end

  test "record_check! sets verdict, last_checked_at and the attributes the check found" do
    email = Phish::Email.create!(email: "test@example.com")

    email.record_check!(verdict: "phishing", confidence: 0.9, details: { attributes: { disposable: true } })

    assert_equal "phishing", email.verdict.classification
    assert_not_nil email.last_checked_at
    assert email.disposable
  end

  test "delegates verdict methods" do
    email = Phish::Email.create!(email: "test@example.com")
    verdict = Verdict.create!(classification: "phishing", confidence_score: 0.9)
    email.update!(verdict: verdict)

    assert email.phishing?
    assert email.dangerous?
    assert_not email.clean?
    assert_not email.safe?
    assert_equal 0.9, email.confidence_score
  end

  test "scopes filter correctly" do
    checked = Phish::Email.create!(email: "checked@example.com", last_checked_at: Time.current)
    unchecked = Phish::Email.create!(email: "unchecked@example.com")
    stale = Phish::Email.create!(email: "stale@example.com", last_checked_at: 25.hours.ago)

    assert_includes Phish::Email.checked, checked
    assert_includes Phish::Email.unchecked, unchecked
    assert_includes Phish::Email.stale, stale
    assert_includes Phish::Email.needs_check, unchecked
    assert_includes Phish::Email.needs_check, stale
  end

  test "verdict association" do
    verdict = Verdict.create!(classification: "phishing")
    email = Phish::Email.create!(email: "test@example.com", verdict: verdict)

    assert_equal verdict, email.verdict
    assert_includes verdict.phish_emails, email
  end

  test "supports soft delete" do
    email = Phish::Email.create!(email: "test@example.com")
    email.discard

    assert email.discarded?
    assert_not_includes Phish::Email.kept, email
    assert_includes Phish::Email.with_discarded.discarded, email
  end

  test "class method find_or_create_for creates new record" do
    loop do
      @unique_email = "test#{SecureRandom.hex(4)}@example.com"
      break unless Phish::Email.exists?(email: @unique_email)
    end

    assert_difference "Phish::Email.count", 1 do
      email = Phish::Email.find_or_create_for(@unique_email)
      assert_equal @unique_email, email.email
    end
  end

  test "class method normalize" do
    assert_equal "test@example.com", Phish::Email.normalize("  TEST@EXAMPLE.COM  ")
  end

  test "class method valid_value?" do
    assert Phish::Email.valid_value?("test@example.com")
    assert Phish::Email.valid_value?("user.name+tag@domain.co.uk")
    assert_not Phish::Email.valid_value?("notanemail")
    assert_not Phish::Email.valid_value?("")
    assert_not Phish::Email.valid_value?(nil)
  end
end
