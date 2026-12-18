# frozen_string_literal: true

class ValidateWebhookDeliveriesServiceWebhookForeignKey < ActiveRecord::Migration[8.1]
  def change
    validate_foreign_key :webhook_deliveries, :service_webhooks
  end
end
