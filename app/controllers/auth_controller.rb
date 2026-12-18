# frozen_string_literal: true

class AuthController < ApplicationController
  before_action :redirect_if_authenticated, only: [ :login, :send_magic_link, :magic_link_login, :password_login ]

  def login
  end

  def password_login
    email = params[:email]
    password = params[:password]

    if email.blank? || password.blank?
      flash.now[:alert] = "Please enter your email and password."
      render :login, status: :unprocessable_entity
      return
    end

    # One answer for every way this can fail, as in the identity API:
    # separate answers for no account, no password and an inactive account
    # told anyone which addresses have accounts and in what state.
    user = User.find_by(email: email)

    if user&.has_password? && user.can_authenticate? && user.authenticate(password)
      sign_in(user)
      redirect_back_or(dashboard_root_path)
    else
      flash.now[:alert] = "Invalid email or password."
      render :login, status: :unprocessable_entity
    end
  end

  def send_magic_link
    email = params[:email]

    if email.blank?
      flash.now[:alert] = "Please enter your email address."
      render :login, status: :unprocessable_entity
      return
    end

    user = User.find_by(email: email)
    user.send_token(:magic_link) if user&.can_authenticate?

    redirect_to login_path, notice: "If an account exists with that email, you'll receive a magic link."
  end

  def magic_link_login
    user = User.find_by_token(:magic_link, params[:token])

    if user.nil?
      redirect_to login_path, alert: "Invalid or expired magic link."
      return
    end

    unless user.token_valid?(:magic_link)
      redirect_to login_path, alert: "This magic link has expired. Please request a new one."
      return
    end

    unless user.can_authenticate?
      redirect_to login_path, alert: "Your account is not active. Please contact support."
      return
    end

    if user.redeem_magic_link
      sign_in(user)
      redirect_back_or(dashboard_root_path)
    else
      redirect_to login_path, alert: "Unable to sign in. Please try again."
    end
  end

  def logout
    sign_out
    redirect_to root_path, notice: "You have been signed out."
  end

  def me
    if user_signed_in?
      render json: {
        user: {
          pd_id: current_user.pd_id,
          public_id: current_user.public_id,
          email: current_user.email,
          name: current_user.full_name,
          username: current_user.username,
          access_level: current_user.access_level,
          email_verified: current_user.email_verified?
        },
        session: {
          impersonating: impersonating?,
          expires_at: current_session.expiration_at
        }
      }
    else
      render json: { error: "Not authenticated" }, status: :unauthorized
    end
  end
end
