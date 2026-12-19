# frozen_string_literal: true

require "test_helper"

class Api::V1::Domain::ProtectionsControllerTest < ActionDispatch::IntegrationTest
  setup do
    @admin = create_test_user(access_level: :admin)
    @key = @admin.user_api_keys.create!(name: "Admin Key").plaintext_key
    @protection = Phish::Protection.create!(
      protectable_type: "Phish::Domain",
      protectable_value: "protected-#{SecureRandom.hex(4)}.com",
      reason: "ours",
      protected_by: @admin
    )
  end

  test "finds a protection by the public id the api returns" do
    get api_v1_domain_protection_path(@protection.public_id), headers: api_headers(api_key: @key)

    assert_response :success
    assert_equal @protection.public_id, JSON.parse(response.body)["id"]
  end

  test "finds a protection by its uuid" do
    get api_v1_domain_protection_path(@protection.id), headers: api_headers(api_key: @key)

    assert_response :success
    assert_equal @protection.public_id, JSON.parse(response.body)["id"]
  end

  test "deletes a protection by its public id" do
    delete api_v1_domain_protection_path(@protection.public_id), headers: api_headers(api_key: @key)

    assert_response :no_content
    assert @protection.reload.discarded?
  end

  test "a removal through the api records who did it" do
    delete api_v1_domain_protection_path(@protection.public_id), headers: api_headers(api_key: @key)

    assert_equal "update", @protection.versions.last.event
    assert_equal @admin.pd_id, @protection.versions.last.whodunnit
  end

  test "answers not found for an unknown public id" do
    get api_v1_domain_protection_path("prt_unknown"), headers: api_headers(api_key: @key)

    assert_response :not_found
  end
end
