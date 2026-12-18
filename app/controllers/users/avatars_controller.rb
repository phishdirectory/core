# frozen_string_literal: true

module Users
  # Public: avatar URLs are embedded in OAuth userinfo and other sites.
  class AvatarsController < ApplicationController
    before_action :set_user_and_variant

    def show
      if @user.has_profile_photo?
        redirect_to rails_blob_url(@user.profile_photo_url(variant: @variant)), allow_other_host: true
      else
        render_initials_avatar
      end
    end

    def initials
      render_initials_avatar
    end

    private

    def set_user_and_variant
      @user = User.find_by!(pd_id: params[:pd_id])
      @variant = User::AVATAR_SIZES.keys.find { |name| name.to_s == params[:variant] } || :thumb
    end

    def render_initials_avatar
      svg = InitialsAvatarService.generate(@user.initials, size: User::AVATAR_SIZES.fetch(@variant))
      expires_in 1.hour, public: true
      render plain: svg, content_type: "image/svg+xml"
    end
  end
end
