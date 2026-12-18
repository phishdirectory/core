# frozen_string_literal: true

module Api
  module V1
    module User
      class UsersController < BaseController
        before_action :require_user!

        def me
          render json: {
            user: serialize_user(current_user)
          }
        end

        def update
          if current_user.update(user_params)
            render json: {
              user: serialize_user(current_user)
            }
          else
            render json: {
              error: "Validation failed",
              details: current_user.errors.full_messages
            }, status: :unprocessable_entity
          end
        end

        private

        def user_params
          params.permit(:first_name, :last_name)
        end

        def serialize_user(user)
          user.api_attributes(
            :public_id, :pd_id, :email, :username, :first_name, :last_name, :full_name, :access_level, :status,
            :created_at, :updated_at
          ).transform_keys(public_id: :id)
        end
      end
    end
  end
end
