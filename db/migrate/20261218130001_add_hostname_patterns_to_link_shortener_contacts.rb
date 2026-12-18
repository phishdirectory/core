# frozen_string_literal: true

# A report about a shortened link goes to the shortener's contact, which is
# found by the shortener's host in hostname_patterns. The seeded shortener
# contacts had none, and seeds do not run again on a database that has data,
# so this gives each one its host. A contact that already has patterns, from
# the admin pages, keeps them.
class AddHostnamePatternsToLinkShortenerContacts < ActiveRecord::Migration[8.1]
  PATTERNS = {
    "bit.ly" => %w[bit.ly bitly.com j.mp],
    "rb.gy" => %w[rb.gy rebrand.ly],
    "Cutt.ly" => %w[cutt.ly]
  }.freeze

  NAMES = %w[
    bit.ly tinyurl.com t.ly rb.gy short.gy is.gd tiny.cc gg.gg shorturl.at clck.ru x.co urlz.fr kurl.ru
    7ink.ru u.to n9.cl shorter.me go-link.ru surl.li e.vg dub.sh snl.ink snick.link Cutt.ly
  ].freeze

  class Contact < ActiveRecord::Base
    self.table_name = "report_abuse_contacts"
  end

  def up
    NAMES.each do |name|
      patterns = PATTERNS.fetch(name) { [ name.downcase ] }
      Contact.where(name: name, contact_type: "other")
             .where("hostname_patterns IS NULL OR hostname_patterns = '[]'::jsonb")
             .update_all(hostname_patterns: patterns)
    end
  end

  def down
    # Leaves the patterns: they are correct, and an admin may rely on them.
  end
end
