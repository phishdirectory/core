# frozen_string_literal: true

require "test_helper"

class Report::CaseEmailTest < ActiveSupport::TestCase
  def from(address)
    Report::CaseEmail.new(from_address: address)
  end

  test "mail from a Cloudflare domain or its subdomain is from Cloudflare" do
    assert from("abuse@cloudflare.com").from_cloudflare?
    assert from("noreply@abuse.cloudflare.net").from_cloudflare?
    assert from("Abuse@CloudFlare.com").from_cloudflare?
  end

  test "a domain that only ends in the same letters is not Cloudflare" do
    assert_not from("abuse@evilcloudflare.com").from_cloudflare?
    assert_not from("abuse@cloudflare.com.evil.example").from_cloudflare?
    assert_not from(nil).from_cloudflare?
  end
end
