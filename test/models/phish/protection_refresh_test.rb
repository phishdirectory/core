# frozen_string_literal: true

require "test_helper"

# A protection decides the verdict, so a change to one checks the protected
# record again at once. Without this, a protected site kept its phishing
# verdict until its next check, up to 4 hours later.
class Phish::ProtectionRefreshTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  setup do
    @admin = create_test_user(access_level: :admin)
    @domain = Phish::Domain.create!(domain: "refresh-#{SecureRandom.hex(3)}.com",
                                    verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9),
                                    last_checked_at: Time.current)
  end

  def protect(value = @domain.domain, type: "Phish::Domain")
    Phish::Protection.create!(protectable_type: type, protectable_value: value, protected_by: @admin)
  end

  test "adding a protection queues a check of the protected record, even when its verdict is fresh" do
    assert_enqueued_with(job: PhishCheckJob, args: [ "domain", @domain.id ]) { protect }
  end

  test "removing a protection queues a check of the record" do
    protection = protect
    clear_enqueued_jobs

    assert_enqueued_with(job: PhishCheckJob, args: [ "domain", @domain.id ]) { protection.discard! }
  end

  test "a protection of a value with no record queues nothing" do
    assert_no_enqueued_jobs(only: PhishCheckJob) { protect("never-seen-#{SecureRandom.hex(3)}.com") }
  end

  test "a change of the reason only queues nothing" do
    protection = protect
    clear_enqueued_jobs

    assert_no_enqueued_jobs(only: PhishCheckJob) { protection.update!(reason: "Known company") }
  end

  test "the queued check makes the verdict protected" do
    perform_enqueued_jobs(only: PhishCheckJob) { protect }

    assert_equal "protected", @domain.reload.verdict.classification
  end

  test "after the protection is gone, a check that learns nothing does not keep the verdict protected" do
    perform_enqueued_jobs(only: PhishCheckJob) { protect }
    protection = Phish::Protection.kept.find_by!(protectable_value: @domain.domain)
    protection.discard!

    @domain.reload.record_check!(verdict: "unknown", confidence: 0.0, details: { service_results: [] })

    assert_equal "unknown", @domain.reload.verdict.classification
  end
end
