# frozen_string_literal: true

module Phish
  # Cloudflare Clef 2, a decision model on Workers AI.
  # https://developers.cloudflare.com/workers-ai/models/clef-2/
  #
  # Clef writes no text. It takes a state and a set of typed questions, and
  # answers each one: a `noul` question with the probability of yes, a
  # `choice` question with one of its criteria keys.
  #
  # This class is deliberately not registered in ServiceFactory. It answers
  # the questions a caller asks and gives no verdict of its own.
  class ClefService < BaseService
    BASE_URL = CloudflareRankingService::BASE_URL
    MODEL = "clef-2"
    MODEL_PATH = "@cf/cloudflare/#{MODEL}".freeze

    # The token or the account id is missing, which no token permission fixes.
    class NotConfigured < AuthenticationError; end

    # A typical request takes about 100 ms.
    TIMEOUT = 20

    # The same token pays for the Radar and URL Scanner calls, and Cloudflare
    # allows 1200 requests per five minutes across the whole v4 API.
    rate_limit :minute, requests: 60, period: 1.minute

    # @param state [String] everything Clef may judge from: it fetches nothing
    # @param questions [Hash] question id => { type:, instructions:, criteria: }
    # @return [Hash] question id => answer, for example
    #   { "in_scope" => { "noul" => 0.93 }, "target" => { "choice" => "steam" } }
    def ask(state:, questions:)
      body = with_rate_limit do
        post(api_connection, "accounts/#{account_id}/ai/run/#{MODEL_PATH}", { model: MODEL, state: state, questions: questions })
      end

      answers = answers_in(body)
      # The keys say what shape came back, without the content.
      raise ServiceError, "#{service_name} gave no answers (response keys: #{response_keys(body)})" unless answers.is_a?(Hash)

      answers
    end

    protected

    # One Cloudflare token serves this service and the Radar services.
    def credentials = Rails.application.credentials.cloudflare || {}

    private

    # The REST API wraps a model's output in `result`. A Workers binding
    # returns the output itself.
    def answers_in(body)
      body = ensure_hash_response(body)
      result = body["result"].is_a?(Hash) ? body["result"] : body

      result["answers"]
    end

    def response_keys(body)
      body = ensure_hash_response(body)
      result = body["result"]

      (body.keys + (result.is_a?(Hash) ? result.keys.map { |key| "result.#{key}" } : [])).first(20).join(", ")
    end

    def account_id
      credentials[:account_id].presence || raise(NotConfigured, "Cloudflare account_id not configured")
    end

    def api_connection
      token = credentials[:api_token].presence
      raise NotConfigured, "Cloudflare API token not configured" unless token

      connection(base_url: BASE_URL, timeout: TIMEOUT, headers: { "Authorization" => "Bearer #{token}" })
    end
  end
end
