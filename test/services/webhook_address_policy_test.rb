# frozen_string_literal: true

require "test_helper"

class WebhookAddressPolicyTest < ActiveSupport::TestCase
  test "allows ordinary public hosts" do
    assert_not WebhookAddressPolicy.obviously_internal?("https://hooks.example.com/notify")
    assert_not WebhookAddressPolicy.obviously_internal?("https://8.8.8.8/notify")
  end

  test "blocks loopback by name and by address" do
    assert WebhookAddressPolicy.obviously_internal?("http://localhost:3000/hook")
    assert WebhookAddressPolicy.obviously_internal?("http://127.0.0.1/hook")
    assert WebhookAddressPolicy.obviously_internal?("http://[::1]/hook")
  end

  test "blocks the cloud metadata endpoint" do
    assert WebhookAddressPolicy.obviously_internal?("http://169.254.169.254/latest/meta-data/"),
           "the link local range is how instance credentials get stolen"
    assert WebhookAddressPolicy.obviously_internal?("http://metadata.google.internal/")
  end

  test "blocks private ranges" do
    %w[
      http://10.0.0.5/hook
      http://172.16.4.4/hook
      http://192.168.1.10/hook
      http://100.64.0.1/hook
    ].each do |url|
      assert WebhookAddressPolicy.obviously_internal?(url), "#{url} should be blocked"
    end
  end

  test "blocks internal-looking hostnames" do
    assert WebhookAddressPolicy.obviously_internal?("http://api.internal/hook")
    assert WebhookAddressPolicy.obviously_internal?("http://printer.local/hook")
  end

  test "blocks a url with no host at all" do
    assert WebhookAddressPolicy.obviously_internal?("not a url")
    assert WebhookAddressPolicy.obviously_internal?("")
  end

  test "blocked_ip? recognises each blocked range" do
    assert WebhookAddressPolicy.blocked_ip?(IPAddr.new("169.254.169.254"))
    assert_not WebhookAddressPolicy.blocked_ip?(IPAddr.new("93.184.216.34"))
  end

  test "blocks IPv4-mapped IPv6 forms of blocked addresses" do
    assert WebhookAddressPolicy.obviously_internal?("http://[::ffff:127.0.0.1]/hook")
    assert WebhookAddressPolicy.obviously_internal?("http://[::ffff:169.254.169.254]/latest/meta-data/")
    assert WebhookAddressPolicy.obviously_internal?("http://[::ffff:10.0.0.5]/hook")
    assert_not WebhookAddressPolicy.obviously_internal?("http://[::ffff:93.184.216.34]/hook")
  end

  test "blocks the unspecified, multicast and special purpose ranges" do
    %w[
      http://[::]/hook
      http://224.0.0.1/hook
      http://239.255.255.250/hook
      http://[ff02::1]/hook
      http://192.0.0.8/hook
      http://198.18.0.1/hook
      http://198.19.255.254/hook
    ].each do |url|
      assert WebhookAddressPolicy.obviously_internal?(url), "#{url} should be blocked"
    end
  end

  test "judges NAT64 and 6to4 addresses by the IPv4 address they carry" do
    assert WebhookAddressPolicy.obviously_internal?("http://[64:ff9b::7f00:1]/hook")
    assert WebhookAddressPolicy.obviously_internal?("http://[64:ff9b::a9fe:a9fe]/latest/meta-data/")
    assert WebhookAddressPolicy.obviously_internal?("http://[2002:7f00:1::]/hook")
    assert WebhookAddressPolicy.obviously_internal?("http://[2002:a00:5::1]/hook")
    assert_not WebhookAddressPolicy.obviously_internal?("http://[64:ff9b::5db8:d822]/hook")
    assert_not WebhookAddressPolicy.obviously_internal?("http://[2002:5db8:d822::1]/hook")
  end

  test "internal? blocks a name that resolves to a blocked address" do
    with_resolver([ "::ffff:169.254.169.254" ]) do
      assert WebhookAddressPolicy.internal?("https://hooks.example.com/notify")
    end
  end

  test "internal? blocks a name that does not resolve" do
    with_resolver([]) do
      assert WebhookAddressPolicy.internal?("https://hooks.example.com/notify")
    end
  end

  test "internal? allows a name that resolves to public addresses" do
    with_resolver([ "93.184.216.34" ]) do
      assert_not WebhookAddressPolicy.internal?("https://hooks.example.com/notify")
    end
  end

  private

  def with_resolver(addresses)
    WebhookAddressPolicy.resolver = PUBLIC_TEST_RESOLVER.class.new(addresses)
    yield
  ensure
    WebhookAddressPolicy.resolver = PUBLIC_TEST_RESOLVER
  end
end
