# frozen_string_literal: true

class ApplicationMailer < ActionMailer::Base
  default from: email_address_with_name(SiteIdentity.sender_address("no-reply"), SiteIdentity::ORG)

  layout "mailer"

  protected

  def sender(local_part, name = SiteIdentity::ORG)
    email_address_with_name(SiteIdentity.sender_address(local_part), name)
  end

  # Marks mail from staging and development so nobody acts on it.
  def env_subject(subject)
    Rails.env.production? ? subject : "[#{Rails.env.upcase}] #{subject}"
  end
end
