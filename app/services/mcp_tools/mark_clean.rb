# frozen_string_literal: true

module McpTools
  # pd_mark_review_clean: marks a suspicious review item as clean
  # (Classifiable#mark_as_clean!), after the person confirms.
  class MarkClean < BaseWriteTool
    include ReviewItem

    # No tool and no page undoes a clean mark, so clients must treat it as
    # destructive.
    write_hints(destructive: true)

    tool_name "pd_mark_review_clean"
    title "Mark a review item clean"
    description "Marks a suspicious item from pd_get_next_review as clean, so it leaves the review queue of " \
                "every reviewer. Use it only when the evidence shows that the item is safe. It works only on " \
                "the verdict suspicious, not phishing: classify a phishing item with pd_classify_review. Before the " \
                "change, the client asks the person to confirm; a client that cannot ask gets the page for " \
                "the change."
    input_schema(properties: { item_id: ReviewItem::ITEM_ID_INPUT }, required: %w[item_id])
    output_schema ReviewItem::CHANGE_RESULT
    requires_scope "review"
    min_level :trusted

    def perform(item_id:)
      item = find_item(item_id)
      refusal = item.mark_clean_refusal
      raise ToolError, "#{Classifiable::REFUSAL_MESSAGES.fetch(refusal)}. Call pd_get_next_review for the next item." if refusal

      with_confirmation("Mark as clean: #{item_label(item)}? It leaves the review queue of every reviewer.",
                        unchanged: -> { { item_id: item.public_id } },
                        version: item.marked_clean_at&.utc&.iso8601(6),
                        target: item) do
        begin
          item.mark_as_clean!(user: user)
        rescue ArgumentError => e
          raise ToolError, e.message
        end
        { item_id: item.public_id, changed: true, not_changed: nil }
      end
    end

    def refusal_url(item) = item_page_url(item)
  end
end
