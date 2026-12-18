# frozen_string_literal: true

class WebhookDelivery < ApplicationRecord
  MAX_ATTEMPTS = 5

  STATUSES = %w[pending delivering delivered failed].freeze
  RETRYABLE_STATUSES = %w[pending failed].freeze

  # Optional: deliveries made before the column existed have no webhook.
  belongs_to :service_webhook, class_name: "Service::Webhook", optional: true, inverse_of: :deliveries

  enum :status, STATUSES.index_by(&:itself), default: "pending", validate: true

  validates :url, presence: true
  validates :event, presence: true

  scope :retryable, -> { where(status: RETRYABLE_STATUSES).where("attempts < ?", MAX_ATTEMPTS) }

  attribute :attempts, :integer, default: 0

  def retryable?
    status.in?(RETRYABLE_STATUSES) && attempts < MAX_ATTEMPTS
  end

  def mark_delivering!
    update!(status: "delivering", last_attempt_at: Time.current)
  end

  def mark_delivered!(response_data = nil)
    update!(status: "delivered", attempts: attempts + 1, response: response_data)
  end

  def mark_failed!(response_data = nil)
    update!(status: "failed", attempts: attempts + 1, response: response_data)
  end

  def retry_later!
    return false unless retryable?

    DeliverWebhookJob.set(wait: retry_delay).perform_later(self)
    true
  end

  def parsed_payload
    return {} if payload.blank?

    JSON.parse(payload)
  rescue JSON::ParserError
    {}
  end

  private

  # Doubles from 30 seconds with each attempt made so far.
  def retry_delay
    (30 * (2**attempts)).seconds
  end
end
