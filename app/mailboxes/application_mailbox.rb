# frozen_string_literal: true

# Inbound email routing for Action Mailbox. See docs/inbound_email_setup.md.
class ApplicationMailbox < ActionMailbox::Base
  # Replies to the abuse reports we sent, which CC the case address.
  routing(Report::Case::INBOUND_ADDRESS => "report/cases")

  routing all: :bounces
end
