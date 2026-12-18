# frozen_string_literal: true

class WebhookService
  class << self
    def notify_user_role_changed(pd_id, new_level, old_level)
      broadcast_event("user.role_changed", {
        pd_id: pd_id,
        new_access_level: new_level,
        old_access_level: old_level,
        changed_at: Time.current.iso8601
      }, webhooks: Service::Webhook.all)
    end

    # The payload carries the user's email, so only the service that created
    # the user receives it.
    def notify_user_created(user, service:)
      broadcast_event("user.created", {
        pd_id: user.pd_id,
        email: user.email,
        created_at: user.created_at.iso8601
      }, webhooks: service.service_webhooks)
    end

    def notify_domain_verdict(domain, verdict)
      broadcast_event("domain.verdict", {
        domain: domain.domain,
        classification: verdict.classification,
        confidence: verdict.confidence_score,
        checked_at: Time.current.iso8601
      }, webhooks: Service::Webhook.all)
    end

    def notify_url_verdict(url, verdict)
      broadcast_event("url.verdict", {
        url: url.url,
        domain: url.domain,
        classification: verdict.classification,
        confidence: verdict.confidence_score,
        checked_at: Time.current.iso8601
      }, webhooks: Service::Webhook.all)
    end

    private

    # Only endpoints that asked for this event receive it. Previously every
    # webhook received every event, so user.created delivered a new user's
    # email address to every registered endpoint of every service.
    def broadcast_event(event, payload, webhooks:)
      unless Service::Webhook::EVENTS.include?(event)
        raise ArgumentError, "Unknown webhook event: #{event}"
      end

      webhooks.subscribed_to(event).includes(:service).find_each do |webhook|
        webhook.deliver(event: event, payload: payload)
      rescue StandardError => e
        Rails.logger.error "[WebhookService] Failed to queue webhook delivery: #{e.message}"
      end
    end
  end
end
