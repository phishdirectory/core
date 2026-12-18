# frozen_string_literal: true

# Soft delete through Discard: discard sets discarded_at instead of deleting
# the row, and undiscard restores it. Discarded rows are hidden by default;
# with_discarded and discarded reach them. Needs a discarded_at column.
module SoftDeletable
  extend ActiveSupport::Concern

  included do
    include Discard::Model

    default_scope -> { kept }
  end
end
