# frozen_string_literal: true

class HeartbeatJob < ApplicationJob
  queue_as QUEUE_MAINTENANCE

  def perform
    Rails.logger.info("[Heartbeat] Application alive at #{Time.current.iso8601}")

    StatsD.gauge("app.heartbeat", 1)
    StatsD.gauge("app.users_active_24h", User.last_seen_within(24.hours.ago).count)
    # The queue tables only exist where Solid Queue runs the jobs.
    StatsD.gauge("app.jobs_pending", SolidQueue::Job.where(finished_at: nil).count) if solid_queue?
  end

  private

  def solid_queue?
    self.class.queue_adapter.is_a?(ActiveJob::QueueAdapters::SolidQueueAdapter)
  end
end
