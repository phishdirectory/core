# frozen_string_literal: true

# Scam categories that trusted users vote on for dangerous records. Included
# through Phish::Observable, whose tables carry the scam_category,
# scam_subcategory, marked_clean_at and marked_clean_by_id columns.
module Classifiable
  extend ActiveSupport::Concern

  # The reasons that classification_refusal_for and mark_clean_refusal give.
  # The text is the message of the ArgumentError that add_classification! and
  # mark_as_clean! raise. The dashboard shows its own text for each reason.
  REFUSAL_MESSAGES = {
    already_classified: "User has already classified this item",
    not_classifiable: "Item is not classifiable (must be phishing or suspicious)",
    marked_clean: "Item has been marked as clean",
    not_suspicious: "Item is not suspicious",
    already_marked_clean: "Item has already been marked clean"
  }.freeze

  included do
    belongs_to :marked_clean_by, class_name: "User", optional: true
    has_many :scam_classifications, as: :classifiable, class_name: "Scam::Classification", dependent: :destroy
    has_many :scam_skips, as: :classifiable, class_name: "Scam::Skip", dependent: :destroy

    scope :needs_classification, -> {
      joins(:verdict)
        .where(verdicts: { classification: Verdict::THREATS })
        .where(scam_category: nil)
        .where(marked_clean_at: nil)
    }

    scope :not_classified_by, ->(user) {
      where.not(id: Scam::Classification.where(classifiable: all, user: user).select(:classifiable_id))
    }

    scope :ordered_by_skip_for, ->(user) {
      skip_subquery = Scam::Skip.where(user: user)
        .where("scam_skips.classifiable_type = ? AND scam_skips.classifiable_id = #{table_name}.id", name)
        .select(:updated_at)
        .limit(1)

      order(
        Arel.sql("(#{skip_subquery.to_sql}) IS NOT NULL ASC"),
        Arel.sql("COALESCE((#{skip_subquery.to_sql}), '1970-01-01'::timestamp) ASC"),
        created_at: :asc
      )
    }

    validates_with Scam::TaxonomyValidator
  end

  def classifiable?
    verdict&.dangerous?
  end

  def marked_clean?
    marked_clean_at.present?
  end

  def classified_by?(user)
    scam_classifications.exists?(user: user)
  end

  def record_skip!(user)
    Scam::Skip.record!(user: user, classifiable: self)
  end

  # Why this person cannot classify the item, or nil when they can.
  #
  # @return [Symbol, nil] :already_classified, :not_classifiable or :marked_clean
  def classification_refusal_for(user)
    if classified_by?(user)
      :already_classified
    elsif !classifiable?
      :not_classifiable
    elsif marked_clean?
      :marked_clean
    end
  end

  # Why the item cannot be marked clean, or nil when it can.
  #
  # @return [Symbol, nil] :not_suspicious or :already_marked_clean
  def mark_clean_refusal
    if !verdict&.suspicious?
      :not_suspicious
    elsif marked_clean?
      :already_marked_clean
    end
  end

  # The item row is locked and reloaded, so two calls at once see each other:
  # the second one finds the first classification and is refused.
  def add_classification!(user:, category:, subcategory: nil, notes: nil)
    with_lock do
      refusal = classification_refusal_for(user)
      raise ArgumentError, REFUSAL_MESSAGES.fetch(refusal) if refusal

      scam_classifications.create!(
        user: user,
        scam_category: category,
        scam_subcategory: subcategory,
        notes: notes
      )

      recalculate_consensus!
    end
  end

  # The item row is locked and reloaded, as in add_classification!, so a
  # second call at once finds the first mark and is refused.
  def mark_as_clean!(user:)
    with_lock do
      refusal = mark_clean_refusal
      raise ArgumentError, REFUSAL_MESSAGES.fetch(refusal) if refusal

      update!(
        marked_clean_at: Time.current,
        marked_clean_by_id: user.id
      )
    end
  end

  def recalculate_consensus!
    return if scam_classifications.empty?

    category_counts = scam_classifications.group(:scam_category).count
    consensus_category = category_counts.max_by { |_, count| count }&.first

    return unless consensus_category

    subcategory_counts = scam_classifications
      .where(scam_category: consensus_category)
      .where.not(scam_subcategory: nil)
      .group(:scam_subcategory)
      .count
    consensus_subcategory = subcategory_counts.max_by { |_, count| count }&.first

    update!(
      scam_category: consensus_category,
      scam_subcategory: consensus_subcategory
    )
  end

  class_methods do
    # Orders items that haven't been skipped first, then by skip time (oldest skips first)
    def classification_queue_for(user, limit: 10)
      needs_classification
        .not_classified_by(user)
        .includes(:verdict)
        .ordered_by_skip_for(user)
        .limit(limit)
    end
  end
end
