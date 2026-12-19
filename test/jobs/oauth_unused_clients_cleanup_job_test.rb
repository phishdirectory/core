# frozen_string_literal: true

require "test_helper"

class OauthUnusedClientsCleanupJobTest < ActiveJob::TestCase
  def app(dynamic: true, created_at: 2.days.ago)
    Doorkeeper::Application.create!(name: "App", redirect_uri: "https://example.com/cb",
                                    confidential: !dynamic, dynamic: dynamic, created_at: created_at)
  end

  def token(application, revoked_at: nil)
    Doorkeeper::AccessToken.create!(application: application, resource_owner_id: create_test_user.id,
                                    expires_in: 2.hours, revoked_at: revoked_at)
  end

  test "deletes dynamic clients that got no unrevoked token in a day" do
    old_unused = app
    old_used = app
    old_revoked = app
    new_unused = app(created_at: 1.hour.ago)
    preregistered = app(dynamic: false)
    token(old_used)
    token(old_revoked, revoked_at: 1.hour.ago)

    OauthUnusedClientsCleanupJob.perform_now

    assert_equal [ old_used, new_unused, preregistered ].map(&:id).sort, Doorkeeper::Application.pluck(:id).sort
    assert_not Doorkeeper::Application.exists?(old_unused.id)
    assert_empty Doorkeeper::AccessToken.where(application_id: old_revoked.id)
  end

  test "runs on the maintenance queue" do
    assert_equal "maintenance", OauthUnusedClientsCleanupJob.new.queue_name
  end
end
