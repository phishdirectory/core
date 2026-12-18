# frozen_string_literal: true

class ApplicationMailer < ActionMailer::Base
  default from: email_address_with_name("no-reply@transactional.phish.directory", "phish.directory")

  layout "mailer"

  protected

  # Marks mail from staging and development so nobody acts on it.
  def env_subject(subject)
    Rails.env.production? ? subject : "[#{Rails.env.upcase}] #{subject}"
  end
end
