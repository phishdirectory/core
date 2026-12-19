# frozen_string_literal: true

# Records when a user skips classifying an item.
# Used to move skipped items to the back of the classification queue.
class Scam::Skip < ApplicationRecord
  self.table_name = "scam_skips"

  belongs_to :classifiable, polymorphic: true
  belongs_to :user

  # Creates the skip, or moves an existing one to the back of the queue. The
  # unique index decides between two skips at the same moment: the second
  # finds the row of the first and touches it.
  def self.record!(user:, classifiable:)
    skip = create_or_find_by!(user: user, classifiable: classifiable)
    skip.touch unless skip.previously_new_record?
    skip
  end
end
