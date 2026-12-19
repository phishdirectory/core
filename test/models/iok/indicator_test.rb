# frozen_string_literal: true

require "test_helper"

class Iok::IndicatorTest < ActiveSupport::TestCase
  DETECTION = {
    "marker" => { "html|contains" => "kit-marker" },
    "condition" => "marker"
  }.freeze

  setup do
    Iok::Indicator.with_discarded.delete_all
    Iok::RuleSet.reset!
  end

  teardown { Iok::RuleSet.reset! }

  def build_indicator(attrs = {})
    Iok::Indicator.new({
      slug: "example-kit",
      title: "Example Kit",
      detection: DETECTION,
      content_digest: "abc123"
    }.merge(attrs))
  end

  test "is valid with a compiling detection block" do
    assert build_indicator.valid?
  end

  test "requires a slug, a title and a digest" do
    indicator = build_indicator(slug: nil, title: nil, content_digest: nil)

    assert_not indicator.valid?
    assert_includes indicator.errors.attribute_names, :slug
    assert_includes indicator.errors.attribute_names, :title
    assert_includes indicator.errors.attribute_names, :content_digest
  end

  test "normalises the slug" do
    assert_equal "example-kit", build_indicator(slug: "  Example-Kit  ").tap(&:valid?).slug
  end

  test "rejects a duplicate slug among kept records" do
    build_indicator.save!

    assert_not build_indicator.valid?
  end

  test "allows the slug of a discarded record to be reused" do
    build_indicator.tap(&:save!).discard

    assert build_indicator.valid?
  end

  # Storing a rule that cannot compile would move the failure from the sync job
  # into an unrelated domain check.
  test "rejects a detection block that does not compile" do
    indicator = build_indicator(detection: { "marker" => { "body|contains" => "x" }, "condition" => "marker" })

    assert_not indicator.valid?
    assert_match(/unknown field/, indicator.errors[:detection].join)
  end

  test "compiles a rule from the stored detection block" do
    indicator = build_indicator

    assert indicator.matches?("html" => "a kit-marker here")
    assert_not indicator.matches?("html" => "nothing here")
  end

  test "summarises itself for verdict details" do
    indicator = build_indicator(tags: %w[kit target.example]).tap(&:save!)
    summary = indicator.to_match_summary

    assert_equal indicator.public_id, summary[:id]
    assert_equal "example-kit", summary[:slug]
    assert_equal %w[kit target.example], summary[:tags]
  end

  test "the enabled scope excludes disabled rows" do
    build_indicator.save!
    build_indicator(slug: "disabled-kit", enabled: false).save!

    assert_equal [ "example-kit" ], Iok::Indicator.enabled.pluck(:slug)
  end

  test "the tagged scope finds indicators by tag" do
    build_indicator(tags: %w[kit target.apple]).save!
    build_indicator(slug: "other-kit", tags: %w[malware]).save!

    assert_equal [ "example-kit" ], Iok::Indicator.tagged("target.apple").pluck(:slug)
  end

  test "a sync update makes no version" do
    indicator = build_indicator.tap(&:save!)

    assert_no_difference -> { indicator.versions.count } do
      indicator.update!(title: "New title", content_digest: "def456", synced_at: Time.current)
      indicator.update_column(:synced_at, 1.minute.from_now)
    end
    assert_empty indicator.versions, "creating a row must not make a version"
  end

  test "an admin change of enabled or the severity override makes a version" do
    indicator = build_indicator.tap(&:save!)

    PaperTrail.request(whodunnit: "pd_admin") do
      indicator.update!(enabled: false)
      indicator.update!(severity_override: "informational")
    end

    assert_equal 2, indicator.versions.count
    assert_equal %w[update update], indicator.versions.map(&:event)
    assert_equal %w[pd_admin pd_admin], indicator.versions.map(&:whodunnit)
  end

  test "search matches part of the title or the slug, ignoring case" do
    build_indicator(slug: "paypal-kit", title: "PayPal Clone").save!
    build_indicator(slug: "other-kit", title: "Microsoft Login").save!

    assert_equal [ "paypal-kit" ], Iok::Indicator.search("paypal clone").pluck(:slug)
    assert_equal [ "other-kit" ], Iok::Indicator.search("OTHER").pluck(:slug)
    assert_empty Iok::Indicator.search("100%")
  end

  test "search treats a percent sign as text, not as a wildcard" do
    build_indicator(slug: "wild-kit", title: "Kit 1005").save!
    build_indicator(slug: "exact-kit", title: "Kit 100% real").save!

    assert_equal [ "exact-kit" ], Iok::Indicator.search("100%").pluck(:slug)
  end

  test "with_effective_severity prefers the override" do
    build_indicator(slug: "plain-kit", severity: "malicious").save!
    build_indicator(slug: "corrected-kit", severity: "malicious", severity_override: "informational").save!

    assert_equal [ "plain-kit" ], Iok::Indicator.with_effective_severity("malicious").pluck(:slug)
    assert_equal [ "corrected-kit" ], Iok::Indicator.with_effective_severity("informational").pluck(:slug)
  end
end
