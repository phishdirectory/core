# frozen_string_literal: true

require "test_helper"

class Phish::PhoneNumberTest < ActiveSupport::TestCase
  test "validates presence of phone_number" do
    phone = Phish::PhoneNumber.new(phone_number: nil)
    assert_not phone.valid?
    assert_includes phone.errors[:phone_number], "can't be blank"
  end

  test "validates uniqueness of phone_number" do
    Phish::PhoneNumber.create!(phone_number: "+14155551234")
    phone = Phish::PhoneNumber.new(phone_number: "+14155551234")
    assert_not phone.valid?
    assert_includes phone.errors[:phone_number], "has already been taken"
  end

  test "validates E.164 format" do
    invalid_numbers = [ "1234567890", "415-555-1234", "(415) 555-1234", "+0123456789" ]

    invalid_numbers.each do |num|
      phone = Phish::PhoneNumber.new(phone_number: num)
      # The normalization might fix some of these, so we test post-normalization
      phone.valid?
      if phone.phone_number !~ /\A\+[1-9]\d{1,14}\z/
        assert_not phone.valid?, "Expected #{num} to be invalid"
      end
    end
  end

  test "normalizes phone number to E.164 format" do
    phone = Phish::PhoneNumber.create!(phone_number: "+1 (415) 555-1234")
    assert_equal "+14155551234", phone.phone_number
  end

  test "extracts country_code automatically" do
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234")
    assert_equal "US", phone.country_code
  end

  test "generates public_id with phn prefix" do
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234")
    assert phone.public_id.start_with?("phn_")
  end

  test "validates phone_type inclusion" do
    phone = Phish::PhoneNumber.new(phone_number: "+14155551234", phone_type: "invalid")
    assert_not phone.valid?
    assert_includes phone.errors[:phone_type], "is not included in the list"
  end

  test "allows valid phone_types" do
    base_number = 14155550000
    %w[mobile voip landline toll_free unknown].each_with_index do |type, i|
      phone = Phish::PhoneNumber.new(phone_number: "+#{base_number + i}", phone_type: type)
      assert phone.valid?, "Expected #{type} to be valid: #{phone.errors.full_messages}"
    end
  end

  test "check status helpers work correctly" do
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234")

    assert_not phone.checked?
    assert phone.stale?

    phone.update!(last_checked_at: Time.current)
    assert phone.checked?
    assert_not phone.stale?

    phone.update!(last_checked_at: 5.hours.ago)
    assert phone.stale?
  end

  test "touch_last_seen! updates last_seen_at" do
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234")
    assert_nil phone.last_seen_at

    phone.touch_last_seen!
    assert_not_nil phone.last_seen_at
    assert_in_delta Time.current, phone.last_seen_at, 1.second
  end

  test "record_check! sets verdict and last_checked_at" do
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234")

    phone.record_check!(verdict: "phishing", confidence: 0.9, details: {})

    assert_equal "phishing", phone.verdict.classification
    assert_not_nil phone.last_checked_at
  end

  test "delegates verdict methods" do
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234")
    verdict = Verdict.create!(classification: "phishing", confidence_score: 0.9)
    phone.update!(verdict: verdict)

    assert phone.phishing?
    assert_not phone.clean?
    assert_equal 0.9, phone.confidence_score
  end


  test "carrier association with counter_cache" do
    carrier = Phish::Carrier.create!(name: "Test Carrier")
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234", carrier: carrier)

    carrier.reload
    assert_equal 1, carrier.phone_numbers_count
    assert_equal carrier, phone.carrier
  end

  test "verdict association" do
    verdict = Verdict.create!(classification: "phishing")
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234", verdict: verdict)

    assert_equal verdict, phone.verdict
    assert_includes verdict.phish_phone_numbers, phone
  end

  test "supports soft delete" do
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234")
    phone.discard

    assert phone.discarded?
    assert_not_includes Phish::PhoneNumber.kept, phone
    assert_includes Phish::PhoneNumber.with_discarded.discarded, phone
  end

  test "class method find_or_create_for creates new record" do
    loop do
      @unique_number = "+1#{SecureRandom.random_number(9_000_000) + 1_000_000}"
      normalized = Phish::PhoneNumber.normalize(@unique_number)
      break unless Phish::PhoneNumber.exists?(phone_number: normalized)
    end

    assert_difference "Phish::PhoneNumber.count", 1 do
      phone = Phish::PhoneNumber.find_or_create_for(@unique_number)
      normalized = Phish::PhoneNumber.normalize(@unique_number)
      assert_equal normalized, phone.phone_number
    end
  end

  test "class method normalize" do
    assert_equal "+14155551234", Phish::PhoneNumber.normalize("+1 (415) 555-1234")
    assert_equal "+442071234567", Phish::PhoneNumber.normalize("+44 20 7123 4567")
  end

  test "class method valid_value?" do
    assert Phish::PhoneNumber.valid_value?("+14155551234")
    assert Phish::PhoneNumber.valid_value?("+442071234567")
    assert_not Phish::PhoneNumber.valid_value?("4155551234")
    assert_not Phish::PhoneNumber.valid_value?("+0123456789")
    assert_not Phish::PhoneNumber.valid_value?("")
    assert_not Phish::PhoneNumber.valid_value?(nil)
  end

  test "a vendor's line type is stored in our own vocabulary" do
    results = [ { service: "ipqualityscore", details: { line_type: "Toll Free", country: "US" } } ]

    assert_equal "toll_free", Phish::PhoneNumber.attributes_from_check(results)[:phone_type]
  end

  test "a check links the carrier the vendor named" do
    phone = Phish::PhoneNumber.create!(phone_number: "+14155551234")
    results = [ { service: "ipqualityscore", details: { carrier: "Example Wireless", line_type: "Wireless" } } ]

    phone.record_check!(verdict: "clean", confidence: 0.8,
                        details: { attributes: Phish::PhoneNumber.attributes_from_check(results) })

    assert_equal "Example Wireless", phone.reload.carrier&.name
    assert_equal 1, phone.carrier.reload.phone_numbers_count
  end

  test "a check without a carrier links none" do
    results = [ { service: "ipqualityscore", details: { line_type: "Wireless" } } ]

    assert_not Phish::PhoneNumber.attributes_from_check(results).key?(:carrier_id)
  end
end
