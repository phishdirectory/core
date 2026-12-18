# frozen_string_literal: true

class OpsMailer < ApplicationMailer
  default from: email_address_with_name("ops@transactional.phish.directory", "phish.directory Ops"),
          to: "ops@phish.directory"

  def new_user_notification
    @user = params[:user]

    mail(subject: env_subject("[NEW USER] #{@user.email} signed up"))
  end

  def username_conflict
    @email = params[:email]
    @desired_username = params[:desired_username]
    @timestamp = Time.current

    mail(subject: env_subject("[USERNAME] Conflict for #{@email}"))
  end
end
