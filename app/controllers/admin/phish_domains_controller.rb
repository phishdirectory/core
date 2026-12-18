# frozen_string_literal: true

module Admin
  class PhishDomainsController < BaseController
    def index
      @domains = Phish::Domain.includes(:verdict)
                              .order(created_at: :desc)
                              .page(params[:page])
    end

    def show
      @domain = Phish::Domain.find_by_public_id!(params[:id])
      @xarf_report = Xarf::ReportGenerator.json_for(@domain)
    end
  end
end
