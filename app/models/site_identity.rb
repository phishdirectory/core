# frozen_string_literal: true

# The names and addresses phish.directory uses in every mail it sends and on
# every page that tells someone where to write. Report::Identity adds the ones
# only the abuse reporting pipeline uses.
module SiteIdentity
  ORG = "phish.directory"
  SUPPORT_EMAIL = "support@phish.directory"
  ABUSE_EMAIL = "abuse@phish.directory"
  OPS_EMAIL = "ops@phish.directory"

  # Outbound mail is sent from this subdomain so that its reputation is kept
  # apart from the people who write to phish.directory itself.
  MAIL_DOMAIN = "transactional.phish.directory"

  def self.sender_address(local_part) = "#{local_part}@#{MAIL_DOMAIN}"
end
