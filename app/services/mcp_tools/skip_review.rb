# frozen_string_literal: true

module McpTools
  # pd_skip_review: moves a review item to the end of the reviewer's own
  # queue (Classifiable#record_skip!). It changes only the order of that
  # queue, so it does not ask the person to confirm.
  class SkipReview < BaseTool
    include ReviewItem

    tool_name "pd_skip_review"
    title "Skip a review item"
    description "Moves an item from pd_get_next_review to the end of your own review queue, when you cannot " \
                "decide now. It changes nothing for other reviewers, and it does not ask the person to " \
                "confirm. Then call pd_get_next_review for the next item. To decide, call pd_classify_review or " \
                "pd_mark_review_clean."
    input_schema(properties: { item_id: ReviewItem::ITEM_ID_INPUT }, required: %w[item_id])
    output_schema ReviewItem::CHANGE_RESULT
    annotations(read_only_hint: false, destructive_hint: false, idempotent_hint: true, open_world_hint: false)
    requires_scope "review"
    min_level :trusted

    def perform(item_id:)
      item = find_item(item_id)
      refusal = item.classification_refusal_for(user)
      if refusal
        raise ToolError, "Item #{item.public_id} is not in your review queue: " \
                         "#{Classifiable::REFUSAL_MESSAGES.fetch(refusal)}. Call pd_get_next_review for the next item."
      end

      item.record_skip!(user)
      { item_id: item.public_id, changed: true, not_changed: nil }
    end
  end
end
