# frozen_string_literal: true

require "test_helper"

class Phish::DomainTldTest < ActiveSupport::TestCase
  test "auto-associates TLD on create" do
    domain = Phish::Domain.create!(domain: "example.com")

    assert_not_nil domain.tld
    assert_equal "com", domain.tld.name
  end

  test "auto-associates TLD on domain change" do
    domain = Phish::Domain.create!(domain: "example.com")
    original_tld = domain.tld

    domain.update!(domain: "example.org")

    assert_not_equal original_tld.id, domain.tld_id
    assert_equal "org", domain.tld.name
  end

  test "without_tld scope returns domains without TLD" do
    with_tld = Phish::Domain.create!(domain: "example.com")
    without_tld = Phish::Domain.new(domain: "example.org")
    without_tld.save(validate: false)
    without_tld.update_column(:tld_id, nil)

    assert_includes Phish::Domain.without_tld, without_tld
    assert_not_includes Phish::Domain.without_tld, with_tld
  end
end
