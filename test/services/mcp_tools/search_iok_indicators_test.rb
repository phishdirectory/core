# frozen_string_literal: true

require "test_helper"

class McpTools::SearchIokIndicatorsTest < ActiveSupport::TestCase
  DETECTION = { "marker" => { "html|contains" => "kit-marker" }, "condition" => "marker" }.freeze

  setup do
    Iok::Indicator.with_discarded.delete_all
    @admin = create_test_user(access_level: :admin)
    @kit = indicator("acme-kit", "Acme Login Kit")
    @cloak = indicator("cloaker", "Cloaking script", severity: "suspicious")
    @webflow = indicator("webflow-site", "Webflow website", severity: "informational", enabled: false)
    @overridden = indicator("bank-kit", "Bank kit", severity_override: "suspicious")
    indicator("removed-kit", "Removed kit").discard!
  end

  def indicator(slug, title, **attrs)
    Iok::Indicator.create!({ slug: slug, title: title, detection: DETECTION, content_digest: "d-#{slug}" }.merge(attrs))
  end

  def search(user: @admin, scopes: %w[check iok], **arguments)
    mcp_call(McpTools::SearchIokIndicators, user: user, scopes: scopes, **arguments)
  end

  def slugs(result) = result.structured_content[:indicators].map { |row| row[:slug] }

  test "lists kept indicators by slug, with the title as untrusted content" do
    result = search

    assert_not result.error?, mcp_text(result)
    assert_equal %w[acme-kit bank-kit cloaker webflow-site], slugs(result)
    row = result.structured_content[:indicators].second
    assert_equal @overridden.public_id, row[:indicator_id]
    assert_equal "malicious", row[:severity]
    assert_equal "suspicious", row[:severity_override]
    assert_equal "suspicious", row[:effective_severity]
    assert_equal true, row[:enabled]
    assert_equal "upstream", row[:source]
    assert_equal "Bank kit", row.dig(:untrusted_content, :title)
  end

  test "filters by text, effective severity and enabled" do
    assert_equal %w[acme-kit], slugs(search(q: "ACME"))
    assert_equal %w[bank-kit cloaker], slugs(search(severity: "suspicious"))
    assert_equal %w[webflow-site], slugs(search(enabled: false))
    assert_equal %w[acme-kit bank-kit cloaker], slugs(search(enabled: true))
  end

  test "pages with a cursor" do
    first = search(limit: 3)
    second = search(limit: 3, cursor: first.structured_content[:next_cursor])

    assert_equal %w[webflow-site], slugs(second)
    assert_equal false, second.structured_content[:has_more]
  end

  test "an unknown severity is a tool error" do
    result = search(severity: "dangerous")

    assert result.error?
    assert_includes mcp_text(result), "malicious"
  end

  test "the scope is missing" do
    result = search(scopes: [ "check" ])

    assert result.error?
    assert_includes mcp_text(result), "IOK indicators"
  end

  test "the account level is too low" do
    result = search(user: create_test_user(access_level: :trusted))

    assert result.error?
    assert_includes mcp_text(result), "account level"
  end
end
