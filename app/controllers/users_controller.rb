# frozen_string_literal: true

class UsersController < ApplicationController
  before_action :redirect_if_authenticated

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

  private

  def signup_params
    params.require(:user).permit(:first_name, :last_name, :email)
  end
end
