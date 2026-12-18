# frozen_string_literal: true

class UsersController < ApplicationController
  before_action :redirect_if_authenticated, only: [ :new, :create ]
  before_action :authenticate_user!, only: [ :show, :edit, :update, :sessions ]
  before_action :set_user, only: [ :show, :edit, :update, :sessions ]
  before_action :authorize_user!, only: [ :edit, :update ]

  def new
    @user = User.new
  end

  def create
    @user = User.new(signup_params)

    if @user.save
      # The first sign-in goes through a magic link, which also verifies the
      # address, rather than signing in straight away.
      @user.send_token(:magic_link)
      redirect_to login_path, notice: "Account created! Check your email for a magic link to sign in."
    else
      render :new, status: :unprocessable_entity
    end
  end

  def show
    unless @user.viewable_by?(current_user)
      redirect_to root_path, alert: "You don't have permission to view this profile."
    end
  end

  def edit
  end

  def update
    if @user.update(user_params)
      redirect_to user_path(@user), notice: "Profile updated successfully."
    else
      render :edit, status: :unprocessable_entity
    end
  end

  def sessions
    @sessions = @user.user_sessions.order(created_at: :desc)
  end

  private

  def set_user
    @user = User.find_by_public_id!(params[:id])
  end

  def authorize_user!
    unless @user == current_user || current_user.admin?
      redirect_to root_path, alert: "You can only edit your own profile."
    end
  end

  def signup_params
    params.require(:user).permit(:first_name, :last_name, :email)
  end

  def user_params
    params.require(:user).permit(:first_name, :last_name, :profile_photo)
  end
end
