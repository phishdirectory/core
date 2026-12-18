# frozen_string_literal: true

module Api
  module V1
    module Url
      # GET/POST /api/v1/url/check and /bulk
      class UrlsController < BaseController
        include ObservableChecks

        checks Phish::Url, param: :url, bulk_param: :urls, bulk_label: "URLs",
               invalid_message: "Invalid URL format"
      end
    end
  end
end
