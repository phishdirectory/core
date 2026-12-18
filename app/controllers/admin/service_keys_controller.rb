# frozen_string_literal: true

module Admin
  class ServiceKeysController < BaseController
    before_action :set_service
    before_action :set_key, only: [ :destroy, :deprecate, :revoke, :trust, :untrust ]
    # A trusted source key writes verdicts straight into the database through
    # Api::V1::Source::EntriesController, so granting it is a privilege grant
    # and not a display setting. A plain admin does not hand out powers it
    # does not itself hold. Withdrawing the grant (untrust) is open to any
    # admin: an admin who spots a source misbehaving should not have to find a
    # superadmin before they can stop it.
    before_action :require_superadmin!, if: :grants_trusted_source?

    def index
      @keys = @service.service_keys.order(created_at: :desc)
    end

    def create
      @key = @service.generate_key!(notes: params[:notes], trusted_source: params[:trusted_source] == "1")
      # The plaintext is never stored, so this is the only time it can be shown.
      redirect_to admin_service_path(@service),
                  notice: "API key created. Copy it now, it cannot be shown again: #{@key.plaintext_key}"
    rescue ActiveRecord::RecordInvalid => e
      redirect_to admin_service_path(@service), alert: "Failed to create key: #{e.message}"
    end

    def destroy
      @key.destroy
      redirect_to admin_service_path(@service), notice: "Key deleted."
    end

    def deprecate
      if @key.may_deprecate?
        @key.deprecate!
        redirect_to admin_service_path(@service), notice: "Key deprecated."
      else
        redirect_to admin_service_path(@service), alert: "Cannot deprecate this key."
      end
    end

    def revoke
      if @key.may_revoke?
        @key.revoke!
        redirect_to admin_service_path(@service), notice: "Key revoked."
      else
        redirect_to admin_service_path(@service), alert: "Cannot revoke this key."
      end
    end

    def trust
      @key.mark_trusted_source!
      redirect_to admin_service_path(@service), notice: "Key marked as a trusted source."
    end

    def untrust
      @key.unmark_trusted_source!
      redirect_to admin_service_path(@service), notice: "Key is no longer a trusted source."
    end

    private

    def grants_trusted_source?
      action_name == "trust" || (action_name == "create" && params[:trusted_source] == "1")
    end

    def set_service
      @service = Service.find_by_public_id!(params[:service_id])
    end

    def set_key
      @key = @service.service_keys.find_by_public_id!(params[:id])
    end
  end
end
