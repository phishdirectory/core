# frozen_string_literal: true

# A scam category and subcategory must come from Scam::TAXONOMY, and the
# subcategory must belong to the category. Used by the classified records
# (Classifiable) and by each vote on them (Scam::Classification).
class Scam::TaxonomyValidator < ActiveModel::Validator
  def validate(record)
    category = record.scam_category
    subcategory = record.scam_subcategory

    record.errors.add(:scam_category, :inclusion, value: category) if category.present? && Scam::CATEGORIES.exclude?(category)
    return if subcategory.blank?

    if category.blank?
      record.errors.add(:scam_subcategory, "requires a scam category to be set")
    elsif !Scam.valid_subcategory?(category, subcategory)
      record.errors.add(:scam_subcategory, "is not valid for the #{category} category")
    end
  end
end
