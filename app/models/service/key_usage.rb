# frozen_string_literal: true

# The old per-key request log. ApiRequest replaced it and nothing writes here
# any more; ApiRequestPruneJob deletes the rows that are left as they age out.
class Service::KeyUsage < ApplicationRecord
  self.table_name = "service_key_usages"

  belongs_to :key, class_name: "Service::Key"
  belongs_to :user, optional: true
end
