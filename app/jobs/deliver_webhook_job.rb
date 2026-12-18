# frozen_string_literal: true

class DeliverWebhookJob < ApplicationJob
  queue_as QUEUE_WEBHOOKS

  # Retries go through the delivery record's own attempt counter
  # (WebhookDelivery#retry_later!), not ActiveJob's retry_on.

  # A webhook endpoint is someone else's server. Without these a hung endpoint
  # held a worker thread until the process was restarted.
  OPEN_TIMEOUT = 5
  READ_TIMEOUT = 10

  # legacy_secret is only passed by jobs queued before deliveries knew their
  # webhook. Every delivery is signed: without a secret, because the webhook
  # is gone or an old retry carried none, nothing is sent.
  def perform(delivery, legacy_secret = nil)
    secret = legacy_secret || delivery.service_webhook&.secret
    return delivery.mark_failed!(error: "No signing secret: the webhook was removed") if secret.nil?

    # Re-check at delivery time, not just at save time: a hostname that was
    # public when the webhook was registered can resolve to a private address
    # later.
    if WebhookAddressPolicy.internal?(delivery.url)
      Rails.logger.warn("[DeliverWebhook] Refusing to deliver to #{delivery.url}: not a public address")
      return delivery.mark_failed!(error: "Refused: URL does not resolve to a public address")
    end

    delivery.mark_delivering!
    response = post(delivery, secret)
    result = {
      status: response.status,
      headers: response.headers.to_h,
      body: response.body.to_s.truncate(10_000)
    }

    if response.success?
      delivery.mark_delivered!(result)
    else
      delivery.mark_failed!(result)
      delivery.retry_later!
    end
  rescue Faraday::Error => e
    delivery.mark_failed!(error: e.message)
    delivery.retry_later!
  end

  private

  def post(delivery, secret)
    timestamp = Time.current.to_i

    Faraday.post(delivery.url) do |req|
      req.options.open_timeout = OPEN_TIMEOUT
      req.options.timeout = READ_TIMEOUT
      req.headers["Content-Type"] = "application/json"
      req.headers["X-Webhook-Event"] = delivery.event
      req.headers["X-Webhook-Delivery"] = delivery.id
      req.headers["X-Webhook-Timestamp"] = timestamp.to_s
      req.headers["X-Webhook-Signature"] = Service::Webhook.sign(secret, delivery.payload, timestamp: timestamp)
      req.body = delivery.payload
    end
  end
end
