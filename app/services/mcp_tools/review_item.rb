# frozen_string_literal: true

module McpTools
  # What the review tools share: the item_id input, the lookup of an item
  # (Review::Queue.find_item), the result schema of a review change, and the
  # dashboard page of an item.
  module ReviewItem
    ITEM_ID_INPUT = {
      type: "string",
      description: "The item_id of a pd_get_next_review result (dom_... or url_...)."
    }.freeze

    # The result of pd_classify_review, pd_mark_review_clean and pd_skip_review.
    CHANGE_RESULT = Schemas.object(
      item_id: Schemas::STRING,
      changed: Schemas::BOOLEAN,
      not_changed: Schemas.nullable(Schemas::STRING)
    ).freeze

    private

    def find_item(item_id)
      Review::Queue.find_item(item_id)
    rescue ActiveRecord::RecordNotFound
      raise ToolError.new("Review item #{item_id} not found. Use the item_id of a pd_get_next_review result.",
                          code: "not_found")
    end

    # A display name of the item for a question: the value, cut to
    # BaseWriteTool::LABEL_VALUE_LENGTH characters, and its ID.
    def item_label(item) = "#{label_value(item.observed_value)} (#{item.public_id})"

    def item_page_url(item)
      site_url(Rails.application.routes.url_helpers.dashboard_classification_path(type: item.class.kind, id: item.public_id))
    end
  end
end
