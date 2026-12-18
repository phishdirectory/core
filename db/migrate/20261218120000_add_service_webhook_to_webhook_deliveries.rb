# frozen_string_literal: true

# A delivery has to know its webhook so the job can read the signing secret
# when it runs. The secret used to travel in the job arguments, and a retry,
# which had no secret to pass, went out unsigned.
class AddServiceWebhookToWebhookDeliveries < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def change
    add_reference :webhook_deliveries, :service_webhook, type: :uuid, index: { algorithm: :concurrently }
    add_foreign_key :webhook_deliveries, :service_webhooks, column: :service_webhook_id,
                    on_delete: :nullify, validate: false
  end
end
