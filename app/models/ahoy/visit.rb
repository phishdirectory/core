# frozen_string_literal: true

class Ahoy::Visit < ApplicationRecord
  self.table_name = "ahoy_visits"

  belongs_to :user, optional: true
  has_many :events, class_name: "Ahoy::Event", dependent: :destroy
end
