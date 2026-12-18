# frozen_string_literal: true

require "test_helper"

class Scam::TaxonomyValidatorTest < ActiveSupport::TestCase
  setup do
    @category = Scam::CATEGORIES.first
    @subcategory = Scam::TAXONOMY[@category][:subcategories].keys.first
    @other_subcategory = Scam::TAXONOMY[Scam::CATEGORIES.second][:subcategories].keys.first
    @domain = Phish::Domain.create!(domain: "taxonomy-#{SecureRandom.hex(4)}.example.com")
  end

  test "a classified record takes a category and a subcategory of it" do
    @domain.assign_attributes(scam_category: @category, scam_subcategory: @subcategory)

    assert @domain.valid?
  end

  test "a classified record refuses an unknown category" do
    @domain.scam_category = "not_a_category"

    assert_not @domain.valid?
    assert @domain.errors.added?(:scam_category, :inclusion, value: "not_a_category")
  end

  test "a subcategory of another category is refused on the record and on a vote" do
    @domain.assign_attributes(scam_category: @category, scam_subcategory: @other_subcategory)
    vote = Scam::Classification.new(scam_category: @category, scam_subcategory: @other_subcategory)

    assert_not @domain.valid?
    assert_not vote.valid?
    assert_includes vote.errors[:scam_subcategory], "is not valid for the #{@category} category"
  end

  test "a subcategory needs a category" do
    @domain.scam_subcategory = @subcategory

    assert_not @domain.valid?
    assert_includes @domain.errors[:scam_subcategory], "requires a scam category to be set"
  end
end
