# frozen_string_literal: true

module Api
  module V1
    module Admin
      class DomainsController < Api::V1::BaseController
        before_action :require_admin!

        # Higher than the public bulk endpoints, which stop at 100, but still
        # bounded: this used to accept an unbounded array and hand it to a job.
        MAX_IMPORT_SIZE = 5_000

        def bulk_import
          domains = Array(params[:domains]).map { |d| d&.strip&.downcase }.compact.uniq

          if domains.empty?
            return render json: { error: "Missing required parameter: domains" }, status: :bad_request
          end

          if domains.size > MAX_IMPORT_SIZE
            return render json: {
              error: "Maximum #{MAX_IMPORT_SIZE} domains per import",
              received: domains.size
            }, status: :bad_request
          end

          job = BulkDomainImportJob.perform_later(domains, current_user.id)

          render json: {
            accepted: domains.size,
            job_id: job.job_id,
            message: "Domains queued for processing"
          }, status: :accepted
        end
      end
    end
  end
end
