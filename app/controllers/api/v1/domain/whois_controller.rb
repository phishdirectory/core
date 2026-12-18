# frozen_string_literal: true

module Api
  module V1
    module Domain
      class WhoisController < BaseController
        rescue_from Phish::BaseService::ServiceError, with: :lookup_unavailable
        rescue_from Phish::BaseService::RateLimitError, with: :rate_limited

        def check
          domain = params[:domain].to_s.strip

          if domain.blank?
            return render json: { error: "Missing required parameter: domain" }, status: :bad_request
          end

          normalized_domain = Phish::Domain.normalize(domain)

          unless Phish::Domain.valid_value?(normalized_domain)
            return render json: { error: "Invalid domain format" }, status: :bad_request
          end

          service = Phish::DomainExpiryService.new
          result = service.lookup(normalized_domain)

          render json: result
        rescue Phish::DomainExpiryService::DomainNotFoundError
          render json: {
            domain: normalized_domain,
            error: "Domain registration information not found",
            queried_at: Time.current.iso8601
          }, status: :not_found
        end

        def bulk
          domains = Array(params[:domains]).compact.map { |d| d.to_s.strip }.uniq

          if domains.empty?
            return render json: { error: "Missing required parameter: domains" }, status: :bad_request
          end

          if domains.size > ObservableChecks::MAX_BULK
            return render json: { error: "Maximum #{ObservableChecks::MAX_BULK} domains per request" }, status: :bad_request
          end

          normalized = domains.index_with { |d| Phish::Domain.normalize(d) }
          normalized_domains = normalized.values.uniq

          invalid_domains = normalized.reject { |_d, value| Phish::Domain.valid_value?(value) }.keys
          if invalid_domains.any?
            return render json: {
              error: "Invalid domain format",
              invalid_domains: invalid_domains.first(10)
            }, status: :bad_request
          end

          service = Phish::DomainExpiryService.new
          lookup_result = service.bulk_lookup(normalized_domains)

          results = normalized_domains.map do |domain|
            lookup_result[:results][domain] || { domain: domain, error: "Lookup failed" }
          end

          render json: {
            results: results,
            count: results.size,
            errors: lookup_result[:errors]
          }
        end

        private

        def rate_limited(error)
          response.headers["Retry-After"] = error.retry_after.to_s if error.retry_after
          render json: { error: "Rate limit exceeded", retry_after: error.retry_after }, status: :too_many_requests
        end

        def lookup_unavailable(error)
          render json: { error: error.message }, status: :service_unavailable
        end
      end
    end
  end
end
