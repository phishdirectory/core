# frozen_string_literal: true

# The names and addresses phish.directory uses in every mail it sends and on
# every page that tells someone where to write. Report::Identity adds the ones
# only the abuse reporting pipeline uses.
module SiteIdentity
  DOMAIN = "phish.directory"
  ORG = DOMAIN

  def self.address(local_part) = "#{local_part}@#{DOMAIN}"

  SUPPORT_EMAIL = address("support")
  ABUSE_EMAIL = address("abuse")
  OPS_EMAIL = address("ops")

  # Outbound mail is sent from this subdomain so that its reputation is kept
  # apart from the people who write to phish.directory itself.
  MAIL_DOMAIN = "transactional.#{DOMAIN}"

  def self.sender_address(local_part) = "#{local_part}@#{MAIL_DOMAIN}"
end
