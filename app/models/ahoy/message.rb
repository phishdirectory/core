# frozen_string_literal: true

class Ahoy::Message < ApplicationRecord
  self.table_name = "ahoy_messages"

  has_encrypted :to
  blind_index :to

  belongs_to :user, polymorphic: true, optional: true
end
