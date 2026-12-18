# frozen_string_literal: true

module Api
  module V1
    module Identity
      class UsersController < BaseController
        before_action :set_user, only: [ :show, :update ]

        def show
          render json: serialize_user(@user)
        end

        def by_email
          email = params[:email]

          if email.blank?
            render json: { error: "Email parameter is required" }, status: :bad_request
            return
          end

          user = ::User.find_by(email: email)

          if user.nil?
            render json: { error: "User not found" }, status: :not_found
            return
          end

          render json: serialize_user(user)
        end

        def create
          if user_params[:email].present? && ::User.exists?(email: user_params[:email])
            render json: { error: "Email already exists" }, status: :unprocessable_entity
            return
          end

          user = ::User.new(user_params)
          user.assign_attributes(user.email_verification_changes) if params[:skip_confirmation]

          if user.save
            WebhookService.notify_user_created(user, service: current_service)
            render json: serialize_user(user), status: :created
          else
            render json: { error: user.errors.full_messages.to_sentence }, status: :unprocessable_entity
          end
        end

        def update
          if @user.update(update_params)
            render json: serialize_user(@user)
          else
            render json: { error: @user.errors.full_messages.to_sentence }, status: :unprocessable_entity
          end
        end

        private

        def set_user
          @user = ::User.find_by_any_id!(params[:id])
        end

        def user_params
          params.permit(:email, :first_name, :last_name, :password, :password_confirmation)
        end

        def update_params
          params.permit(:first_name, :last_name)
        end

        def serialize_user(user)
          user.api_attributes(
            :pd_id, :public_id, :email, :first_name, :last_name, :full_name, :username, :status, :access_level,
            :staff, :pd_dev, :email_verified, :has_password, :locked_at, :created_at, :updated_at
          )
        end
      end
    end
  end
end
