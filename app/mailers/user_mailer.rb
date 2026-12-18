# frozen_string_literal: true

# The token mails issue their token when the job renders them, so the raw
# token never sits in the job arguments. Issuing replaces any token of the
# same kind that is still outstanding.
class UserMailer < ApplicationMailer
  default from: email_address_with_name("no-reply@transactional.phish.directory", "phish.directory"),
          reply_to: email_address_with_name("support@phish.directory", "phish.directory Support")

  def welcome
    @user = params[:user]
    mail(
      to: email_address_with_name(@user.email, @user.full_name),
      from: email_address_with_name("welcome@transactional.phish.directory", "phish.directory"),
      subject: env_subject("Welcome to phish.directory!")
    )
  end

  def magic_link
    @user = params[:user]
    @magic_link_url = magic_link_login_url(token: @user.issue_token!(:magic_link))
    @expires_at = @user.magic_link_expires_at

    mail(
      to: email_address_with_name(@user.email, @user.full_name),
      from: email_address_with_name("login@transactional.phish.directory", "phish.directory"),
      subject: env_subject("Your login link for phish.directory")
    )
  end

  def password_reset
    @user = params[:user]
    @reset_url = reset_password_url(token: @user.issue_token!(:password_reset))
    @expires_at = @user.password_reset_expires_at

    mail(
      to: email_address_with_name(@user.email, @user.full_name),
      from: email_address_with_name("security@transactional.phish.directory", "phish.directory"),
      subject: env_subject("Reset your password - phish.directory")
    )
  end

  def email_confirmation
    @user = params[:user]
    @confirmation_url = confirm_email_url(token: @user.issue_token!(:confirmation))

    mail(
      to: email_address_with_name(@user.email, @user.full_name),
      from: email_address_with_name("verify@transactional.phish.directory", "phish.directory"),
      subject: env_subject("Confirm your email - phish.directory")
    )
  end
end
