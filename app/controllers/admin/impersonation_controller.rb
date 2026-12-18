# frozen_string_literal: true

module Admin
  # Not an Admin::BaseController: while impersonating, the signed-in user is
  # the one being impersonated, who is usually not an admin.
  class ImpersonationController < ApplicationController
    before_action :authenticate_user!
    before_action :require_impersonating!

    def destroy
      stop_impersonating!
      redirect_to admin_root_path, notice: "Stopped impersonating. Welcome back!"
    end

    private

    def require_impersonating!
      unless impersonating?
        redirect_to root_path, alert: "You are not impersonating anyone."
      end
    end
  end
end
