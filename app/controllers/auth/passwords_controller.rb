# frozen_string_literal: true

module Auth
  class PasswordsController < ApplicationController
    before_action :redirect_if_authenticated
    before_action :set_user_from_token, only: [ :edit, :update ]

    # The reset token is in the path and stays valid for two hours. Ahoy
    # stores a new visit's landing page, and a browser sends the page URL as
    # the Referer, so neither may see these pages. The browser may not cache
    # them either.
    skip_before_action :track_ahoy_visit, only: [ :edit, :update ]
    before_action only: [ :edit, :update ] do
      response.set_header("Referrer-Policy", "no-referrer")
      response.set_header("Cache-Control", "no-store")
    end

    def new
    end

    def create
      email = params[:email]

      if email.blank?
        flash.now[:alert] = "Please enter your email address."
        render :new, status: :unprocessable_entity
        return
      end

      user = User.find_by(email: email)

      if user&.can_authenticate? && user.has_password?
        user.send_token(:password_reset)
      end

      # Always show success message to prevent email enumeration
      redirect_to login_path, notice: "If an account exists with that email and has a password set, you'll receive reset instructions."
    end

    def edit
    end

    def update
      if @user.reset_password(params[:password], params[:password_confirmation])
        redirect_to login_path, notice: "Your password has been reset. You can now sign in."
      else
        flash.now[:alert] = @user.errors.full_messages.to_sentence
        render :edit, status: :unprocessable_entity
      end
    end

    private

    def set_user_from_token
      @user = User.find_by_token(:password_reset, params[:token])
      return if @user&.token_valid?(:password_reset)

      redirect_to forgot_password_path, alert: "This password reset link is invalid or has expired."
    end
  end
end
