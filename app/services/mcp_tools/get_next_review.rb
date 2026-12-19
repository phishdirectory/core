# frozen_string_literal: true

module McpTools
  # pd_get_next_review: the next item in the reviewer's classification
  # queue (Review::Queue), with its verdict and the scam category keys.
  #
  # It gives no classification of another reviewer and no consensus
  # category, as the dashboard does not, so the reviewer is not biased.
  class GetNextReview < BaseTool
    include ReviewItem

    EMPTY = "The review queue is empty. Tell the person that nothing waits for review."

    SKIPPED = "The reviewer skipped this item already. Skipped items come last, so every item left is one that " \
              "the reviewer skipped. Stop, and tell the person. Continue with skipped items only if the person asks."

    CATEGORY = Schemas.object(
      key: Schemas::STRING,
      label: Schemas::STRING,
      subcategories: Schemas.array(Schemas::STRING)
    ).freeze

    tool_name "pd_get_next_review"
    title "Get the next review item"
    description "Gives the next domain or URL in your review queue: an item with the verdict phishing or " \
                "suspicious that has no scam category yet. The result has the verdict with its sources (as " \
                "pd_get_verdict gives it), the scam category and subcategory keys to choose from, and how many " \
                "items wait, this one included. Then call pd_classify_review with a category, pd_mark_review_clean if a " \
                "suspicious item is safe, or pd_skip_review to see it later. Do not call pd_check_value on the item " \
                "first: the verdict is here. It does not show the classifications of other reviewers. Skipped items " \
                "stay in the queue, at its end: skipped is true when the reviewer skipped this item already, " \
                "and then only skipped items are left. When the queue is empty, item_id is null."
    input_schema(properties: {})
    output_schema Schemas.object(
      item_id: Schemas.nullable(Schemas::STRING),
      kind: Schemas.nullable(Schemas::STRING),
      value: Schemas.nullable(Schemas::STRING),
      verdict: Schemas.nullable(Schemas::VERDICT),
      scam_categories: Schemas.array(CATEGORY),
      queue_remaining: Schemas::INTEGER,
      skipped: Schemas::BOOLEAN
    )
    requires_scope "review"
    min_level :trusted

    def perform
      queue = Review::Queue.new(user)
      item = queue.next_item
      {
        item_id: item&.public_id,
        kind: item&.class&.kind,
        value: item&.observed_value,
        verdict: item && GetVerdict.new(user).describe(item.class.kind, item),
        scam_categories: scam_categories,
        queue_remaining: queue.count,
        skipped: item.present? && item.scam_skips.exists?(user: user)
      }
    end

    def notes(data)
      if data[:item_id].nil? then [ EMPTY ]
      elsif data[:skipped] then [ SKIPPED ]
      else []
      end
    end

    private

    def scam_categories
      Scam.taxonomy_for_select.map do |category|
        { key: category[:value], label: category[:label],
          subcategories: category[:subcategories].map { |subcategory| subcategory[:value] } }
      end
    end
  end
end
