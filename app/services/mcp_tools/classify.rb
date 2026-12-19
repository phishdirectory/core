# frozen_string_literal: true

module McpTools
  # pd_classify_review: adds the reviewer's scam category vote to a review item
  # (Classifiable#add_classification!), after the person confirms.
  class Classify < BaseWriteTool
    include ReviewItem

    # The most characters of the notes that the question shows.
    NOTES_PREVIEW_LENGTH = 80

    tool_name "pd_classify_review"
    title "Classify a review item"
    description "Adds your scam category to an item from pd_get_next_review, as a vote: the category that most " \
                "reviewers pick becomes the item's category. Use a key from scam_categories of " \
                "pd_get_next_review, and a subcategory key of that category if one fits. Before the change, " \
                "the client asks the person to confirm; a client that cannot ask gets the page for the change. " \
                "You can classify an item one time. For a suspicious item that is safe, call pd_mark_review_clean; to " \
                "decide later, call pd_skip_review."
    input_schema(
      properties: {
        item_id: ReviewItem::ITEM_ID_INPUT,
        scam_category: { type: "string", description: "A category key from scam_categories, such as impersonation." },
        scam_subcategory: { type: "string", description: "Optional. A subcategory key of that category." },
        notes: { type: "string", description: "Optional. Why you chose the category, for other reviewers." }
      },
      required: %w[item_id scam_category]
    )
    output_schema ReviewItem::CHANGE_RESULT
    requires_scope "review"
    min_level :trusted

    def perform(item_id:, scam_category:, scam_subcategory: nil, notes: nil)
      item = find_item(item_id)
      scam_subcategory = scam_subcategory.presence
      check_taxonomy!(scam_category, scam_subcategory)
      refuse!(item.classification_refusal_for(user))

      with_confirmation(question(item, scam_category, scam_subcategory, notes.presence),
                        unchanged: -> { { item_id: item.public_id } },
                        version: item.scam_classifications.where(user: user).count,
                        target: item) do
        begin
          item.add_classification!(user: user, category: scam_category, subcategory: scam_subcategory,
                                   notes: notes.presence)
        rescue ArgumentError => e
          raise ToolError, e.message
        end
        { item_id: item.public_id, changed: true, not_changed: nil }
      end
    end

    def refusal_url(item) = item_page_url(item)

    private

    def check_taxonomy!(category, subcategory)
      unless Scam::CATEGORIES.include?(category)
        raise ToolError, "Unknown scam_category #{category}. Use a key from scam_categories of pd_get_next_review."
      end
      return if subcategory.nil? || Scam.valid_subcategory?(category, subcategory)

      raise ToolError, "Unknown scam_subcategory #{subcategory} for #{category}. Use a key from the subcategories " \
                       "of #{category}, or leave it out."
    end

    def refuse!(refusal)
      raise ToolError, "#{Classifiable::REFUSAL_MESSAGES.fetch(refusal)}. Call pd_get_next_review for the next item." if refusal
    end

    # The action comes first, then the item, then a cut preview of the notes.
    # The full notes are in the arguments, which the request state binds.
    def question(item, category, subcategory, notes)
      label = Scam.category_name(category)
      label += " (#{subcategory})" if subcategory
      text = "Classify as #{label}: #{item_label(item)}?"
      text += " Notes: #{notes.squish.truncate(NOTES_PREVIEW_LENGTH)}" if notes
      text
    end
  end
end
