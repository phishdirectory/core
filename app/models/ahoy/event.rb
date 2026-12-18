# frozen_string_literal: true

class Ahoy::Event < ApplicationRecord
  self.table_name = "ahoy_events"

  include Ahoy::QueryMethods

  belongs_to :visit, class_name: "Ahoy::Visit", optional: true
  belongs_to :user, optional: true
end
