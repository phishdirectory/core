# frozen_string_literal: true

require "test_helper"

# Schema 3 is the newest X-ARF schema abusix publishes, and it describes a
# report as a ReportClass plus a ReportType.
class Xarf::CategoryMapperTest < ActiveSupport::TestCase
  test "phishing maps onto the content class" do
    assert_equal(
      { report_class: "Content", report_type: "Phishing" },
      Xarf::CategoryMapper.to_xarf("phishing")
    )
  end

  test "an unconfirmed site is still reported, with the class the schema has" do
    mapping = Xarf::CategoryMapper.to_xarf("suspicious")

    assert_equal "Content", mapping[:report_class]
    assert_equal "Phishing", mapping[:report_type]
  end

  test "clean, unknown and protected domains are never reported" do
    %w[clean unknown protected].each do |classification|
      assert_nil Xarf::CategoryMapper.to_xarf(classification)
    end
  end

  test "severity uses the closed enum the schema defines" do
    assert_equal "high", Xarf::CategoryMapper.severity_for_confidence(0.95)
    assert_equal "medium", Xarf::CategoryMapper.severity_for_confidence(0.7)
    assert_equal "low", Xarf::CategoryMapper.severity_for_confidence(0.2)
    assert_equal "low", Xarf::CategoryMapper.severity_for_confidence(nil)
  end
end
