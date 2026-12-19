# frozen_string_literal: true

# Seeds do not run again on a database that has data, so this applies the
# seed changes for the contacts that move off browser-filled web forms.
#
# A contact changes only while it still has the method the seeds gave it, so
# a contact an admin already changed keeps the admin's settings. Submissions
# that are still waiting go out by the new method, because the job reads the
# contact's method when it sends.
class MoveAbuseContactsOffWebForms < ActiveRecord::Migration[8.1]
  # Name => [method it must still have, attributes to set]
  CHANGES = {
    "Cloudflare" => [ "web_form", { method: "api", notes: "Sent through the Abuse Reports API as our account, so reports show in the dashboard. The abuse@cloudflare.com email will not work." } ],
    "Netcraft" => [ "web_form", { method: "api", notes: "Report API v3, no key needed." } ],
    "Spamhaus" => [ "web_form", { method: "api", notes: "Submission API. Skipped until spamhaus.api_key is set." } ],
    "CRDF ThreatCenter" => [ "web_form", { method: "api", notes: "API v2. Skipped until crdf.api_key is set." } ],
    "ChainPatrol" => [ "web_form", { method: "api", notes: "For crypto/web3 phishing sites. Skipped until chainpatrol.api_key is set." } ],
    "Hostinger" => [ "web_form", { method: "email", email: "abuse@hostinger.com" } ],
    "NameSilo" => [ "web_form", { method: "email", email: "abuse@namesilo.com" } ],
    "Porkbun" => [ "web_form", { method: "email", email: "abuse@porkbun.com" } ],
    "Registrar.eu" => [ "web_form", { method: "email", email: "support@openprovider.zendesk.com" } ],
    "Tucows" => [ "web_form", { method: "email", email: "domainabuse@tucows.com" } ],
    "Vercel" => [ "web_form", { method: "email", email: "abuse@vercel.com" } ],
    "is.gd" => [ "web_form", { method: "email", email: "abuse@is.gd" } ],
    "Wix" => [ "web_form", { method: "email", email: "abuse@wix.com" } ],
    "Forcepoint" => [ "web_form", { method: "email", email: "URL-feedback@forcepoint.com" } ]
  }.freeze

  RETIRED = {
    "000webhost.com" => "Shut down in October 2024. Its sites moved to Hostinger.",
    "Cyren" => "Shut down in 2023."
  }.freeze

  MINZO = { "snl.ink" => nil, "snick.link" => "Now Minzo." }.freeze

  class Contact < ActiveRecord::Base
    self.table_name = "report_abuse_contacts"
    self.inheritance_column = nil
  end

  def up
    now = Time.current

    # A contact keeps its email when it has one: an admin may have set it.
    CHANGES.each do |name, (from, attrs)|
      scope = Contact.where(name: name, method: from)
      scope.where(email: [ nil, "" ]).update_all(email: attrs[:email]) if attrs[:email]
      changed = scope.update_all(attrs.except(:email).merge(updated_at: now))
      say "#{name}: #{changed} moved to #{attrs[:method]}"
    end

    RETIRED.each do |name, notes|
      changed = Contact.where(name: name, active: true).update_all(active: false, notes: notes, updated_at: now)
      say "#{name}: #{changed} retired"
    end

    MINZO.each do |name, notes|
      attrs = { web_form_url: "https://minzo.link/report", updated_at: now }
      attrs[:notes] = notes if notes
      changed = Contact.where(name: name, web_form_url: "https://snick.link/report").update_all(attrs)
      say "#{name}: #{changed} moved to Minzo"
    end
  end

  def down
    # Leaves the contacts as they are: the old web forms did not work.
  end
end
