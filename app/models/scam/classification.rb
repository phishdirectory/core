# frozen_string_literal: true

# Records a user's scam category vote for a classifiable item (domain, URL, etc.)
# Each user can only vote once per item, but multiple users can vote on the same item.
class Scam::Classification < ApplicationRecord
  include EncodedIds::UuidIdentifiable

  self.table_name = "scam_classifications"
  set_public_id_prefix "scl"

  belongs_to :classifiable, polymorphic: true
  belongs_to :user

  validates :scam_category, presence: true
  validates :user_id, uniqueness: {
    scope: [ :classifiable_type, :classifiable_id ],
    message: "has already classified this item"
  }
  validates_with Scam::TaxonomyValidator

  scope :recent, -> { order(created_at: :desc) }

  after_create :update_classifiable_consensus
  after_destroy :update_classifiable_consensus

  def category_name
    Scam.category_name(scam_category)
  end

  private

  def update_classifiable_consensus
    classifiable.recalculate_consensus!
  end
end
