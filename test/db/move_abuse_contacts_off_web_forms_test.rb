# frozen_string_literal: true

require "test_helper"
require Rails.root.join("db/migrate/20261219120000_move_abuse_contacts_off_web_forms")

# Production keeps the contacts the old seeds made, so this migration is what
# moves them. It must leave alone what an admin changed.
class MoveAbuseContactsOffWebFormsTest < ActiveSupport::TestCase
  def migrate
    ActiveRecord::Migration.suppress_messages { MoveAbuseContactsOffWebForms.new.up }
  end

  def contact(name, **attrs)
    create_test_abuse_contact({ name: name, method: :web_form, email: nil, web_form_url: "https://form.example/#{name.parameterize}" }.merge(attrs))
  end

  test "seeded web form contacts move to their API or email" do
    cloudflare = contact("Cloudflare")
    porkbun = contact("Porkbun")

    migrate

    assert cloudflare.reload.contact_api?
    assert porkbun.reload.contact_email?
    assert_equal "abuse@porkbun.com", porkbun.email
  end

  test "an admin's email and an admin's method stay" do
    hostinger = contact("Hostinger", email: "admin-set@hostinger.example")
    tucows = contact("Tucows", method: :email, email: "admin-set@tucows.example")

    migrate

    assert hostinger.reload.contact_email?
    assert_equal "admin-set@hostinger.example", hostinger.email
    assert_equal "admin-set@tucows.example", tucows.reload.email
  end

  test "dead services are turned off and snick.link moves to Minzo" do
    cyren = contact("Cyren")
    snick = contact("snick.link", web_form_url: "https://snick.link/report")

    migrate

    assert_not cyren.reload.active?
    assert_equal "https://minzo.link/report", snick.reload.web_form_url
  end
end
