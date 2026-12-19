# frozen_string_literal: true

require "flipper"
require "flipper/adapters/active_record"

Flipper.configure do |config|
  config.adapter { Flipper::Adapters::ActiveRecord.new }
end

# Groups that can be enabled from the Flipper UI. The level groups read the
# User predicates, so a user who cannot sign in drops out of them.
{
  trusted: :trusted?,
  admins: :admin?,
  superadmins: :superadmin?,
  owners: :owner?,
  staff: :staff?,
  pd_devs: :pd_dev?
}.each do |group, predicate|
  Flipper.register(group) { |actor| actor.respond_to?(predicate) && actor.public_send(predicate) }
end

# A stable 10% of users. The bucket comes from a checksum of the Flipper id:
# String#hash and Integer#hash are salted per process, so they put a user in
# a different bucket in every worker and after every restart.
Flipper.register(:beta_users) do |actor|
  actor.respond_to?(:flipper_id) && Zlib.crc32(actor.flipper_id.to_s) % 100 < 10
end

Rails.application.config.after_initialize do
  # Skip unless the Flipper table is really there. Booting must not depend on
  # the database, or db:create, db:test:prepare, db:migrate and asset builds
  # all fail before they can create it. table_exists? only answers the "table"
  # half of that question. It raises when the database itself is absent or
  # unreachable, so catch that too.
  flipper_table_ready =
    begin
      ActiveRecord::Base.connection.table_exists?(:flipper_features)
    rescue ActiveRecord::ActiveRecordError => e
      Rails.logger.info("[Flipper] Skipping default flags: #{e.class}: #{e.message}")
      false
    end

  next unless flipper_table_ready

  # Automated abuse reporting. Added disabled; enable it in the admin UI.
  Flipper.add(:auto_reporting) unless Flipper.exist?(:auto_reporting)

  # Sends FishFish only the reports in its scope. Added disabled: the
  # Cloudflare token needs "Account > Workers AI: Read" and "Edit" first.
  Flipper.add(:fishfish_scope) unless Flipper.exist?(:fishfish_scope)
end
