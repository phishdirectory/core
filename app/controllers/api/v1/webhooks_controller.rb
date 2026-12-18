# frozen_string_literal: true

module Api
  module V1
    class WebhooksController < BaseController
      before_action :require_service!

      def index
        webhooks = current_service.service_webhooks.order(created_at: :desc)

        render json: {
          webhooks: webhooks.map { |w| serialize_webhook(w) },
          count: webhooks.size
        }
      end

      def create
        webhook = current_service.service_webhooks.new(webhook_params)

        if webhook.save
          render json: {
            webhook: serialize_webhook(webhook),
            secret: webhook.secret # The only response that includes it
          }, status: :created
        else
          render json: {
            error: "Validation failed",
            details: webhook.errors.full_messages
          }, status: :unprocessable_entity
        end
      end

      def destroy
        webhook = find_webhook(params[:id])
        webhook.discard

        render json: { success: true }
      end

      private

      def webhook_params
        permitted = params.permit(:url, events: [])
        # Default to every event so an existing integration that does not know
        # about subscriptions keeps behaving the same way.
        permitted[:events] = Service::Webhook::EVENTS if permitted[:events].blank?
        permitted
      end

      def find_webhook(id)
        # Scoped to the calling service. Accepts a public id (swh_...) or a UUID.
        if id.to_s.start_with?("swh_")
          current_service.service_webhooks.find_by_public_id!(id)
        else
          current_service.service_webhooks.find(id)
        end
      end

      def serialize_webhook(webhook)
        {
          id: webhook.public_id,
          url: webhook.url,
          events: webhook.events,
          # There is no active column. A webhook is active until it is
          # soft deleted, which is what destroy does.
          active: webhook.kept?,
          created_at: webhook.created_at.iso8601
        }
      end
    end
  end
end
