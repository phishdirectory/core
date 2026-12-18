# frozen_string_literal: true

class BouncesMailbox < ApplicationMailbox
  def process
    Rails.logger.info("[BouncesMailbox] Unrouted email from: #{mail.from&.first} to: #{mail.to&.join(', ')}")
    bounced!
  end
end
