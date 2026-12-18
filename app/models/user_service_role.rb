# frozen_string_literal: true

# A user's access level for one service, overriding their global level there.
class UserServiceRole < ApplicationRecord
  include SoftDeletable
  include EncodedIds::UuidIdentifiable

  # Not "usr": that is User's prefix, and a public id has to say which model
  # it belongs to.
  set_public_id_prefix "rol"

  belongs_to :user
  belongs_to :service
  belongs_to :granted_by, class_name: "User", optional: true

  has_paper_trail

  enum :role, AccessLevel::NAMES.index_by(&:itself), scopes: false, validate: true

  validates :user_id, uniqueness: { scope: :service_id, conditions: -> { kept } }

  def grant!(new_role, by: nil)
    update!(role: new_role, granted_by: by, granted_at: Time.current)
  end
end
