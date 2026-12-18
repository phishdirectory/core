# frozen_string_literal: true

module Api
  module V1
    module Domain
      # GET/POST /api/v1/domain/check and /bulk
      class DomainsController < BaseController
        include ObservableChecks

        checks Phish::Domain, param: :domain, bulk_param: :domains, bulk_label: "domains",
               invalid_message: "Invalid domain format"
      end
    end
  end
end
