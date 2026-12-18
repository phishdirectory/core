# frozen_string_literal: true

module Admin
  class UsersController < BaseController
    before_action :set_user, except: [ :index, :new, :create, :search ]
    before_action :authorize_view!, only: [ :show ]
    before_action :authorize_manage!, only: [ :edit, :update, :destroy, :impersonate, :suspend, :reactivate, :lock, :unlock, :make_admin, :remove_privileges, :add_service_role, :remove_service_role ]
    before_action :require_superadmin!, only: [ :make_admin, :remove_privileges ]

    def index
      @users = User.includes(:user_sessions).order(created_at: :desc).page(params[:page])
    end

    def show
    end

    def new
      @user = User.new
    end

    def create
      @user = User.new(user_params)

      if @user.save
        redirect_to admin_user_path(@user), notice: "User created successfully."
      else
        render :new, status: :unprocessable_entity
      end
    end

    def edit
    end

    def update
      if @user.update(user_params)
        redirect_to admin_user_path(@user), notice: "User updated successfully."
      else
        render :edit, status: :unprocessable_entity
      end
    end

    def destroy
      if @user.destroy
        redirect_to admin_users_path, notice: "User deleted."
      else
        redirect_to admin_user_path(@user), alert: "Unable to delete user."
      end
    end

    def search
      query = "%#{ActiveRecord::Base.sanitize_sql_like(params[:q].to_s)}%"
      @users = User.where("email ILIKE ? OR first_name ILIKE ? OR last_name ILIKE ?",
                          query, query, query)
                   .includes(:user_sessions)
                   .limit(20)
      render :index
    end

    def impersonate
      unless current_user.can_impersonate?
        redirect_to admin_user_path(@user), alert: "You cannot impersonate users."
        return
      end

      unless @user.impersonatable_by?(current_user)
        redirect_to admin_user_path(@user), alert: "You cannot impersonate this user."
        return
      end

      sign_in(@user, impersonator: current_user)
      redirect_to dashboard_root_path, notice: "Now impersonating #{@user.full_name}."
    end

    def suspend
      if @user.may_suspend?
        @user.suspend!
        redirect_to admin_user_path(@user), notice: "User suspended."
      else
        redirect_to admin_user_path(@user), alert: "Cannot suspend this user."
      end
    end

    def reactivate
      if @user.may_reactivate?
        @user.reactivate!
        redirect_to admin_user_path(@user), notice: "User reactivated."
      else
        redirect_to admin_user_path(@user), alert: "Cannot reactivate this user."
      end
    end

    def lock
      @user.lock!
      redirect_to admin_user_path(@user), notice: "User account locked."
    end

    def unlock
      @user.unlock!
      redirect_to admin_user_path(@user), notice: "User account unlocked."
    end

    def make_admin
      @user.make_admin!
      redirect_to admin_user_path(@user), notice: "User promoted to admin."
    end

    def remove_privileges
      @user.remove_privileges!
      redirect_to admin_user_path(@user), notice: "User privileges removed."
    end

    def add_service_role
      service = Service.find(params[:service_id])
      @user.assign_service_role!(service, params[:role], granted_by: current_user)
      redirect_to admin_user_path(@user), notice: "Service role saved."
    rescue ActiveRecord::RecordNotFound
      redirect_to admin_user_path(@user), alert: "Service not found."
    rescue ActiveRecord::RecordInvalid => e
      redirect_to admin_user_path(@user), alert: "Failed to add role: #{e.message}"
    end

    def remove_service_role
      @user.service_roles.find(params[:role_id]).discard
      redirect_to admin_user_path(@user), notice: "Service role removed."
    rescue ActiveRecord::RecordNotFound
      redirect_to admin_user_path(@user), alert: "Role not found."
    end

    private

    def set_user
      @user = User.find_by_any_id!(params[:id])
    end

    def authorize_view!
      unless @user.viewable_by?(current_user)
        redirect_to admin_users_path, alert: "You cannot view this user."
      end
    end

    def authorize_manage!
      unless @user.viewable_by?(current_user)
        redirect_to admin_users_path, alert: "You cannot manage this user."
      end
    end

    def user_params
      permitted = [ :first_name, :last_name, :email, :profile_photo ]
      permitted += [ :access_level, :staff, :pd_dev ] if current_user.superadmin?
      params.require(:user).permit(permitted)
    end
  end
end
