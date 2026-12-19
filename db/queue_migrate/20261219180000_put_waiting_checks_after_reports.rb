# frozen_string_literal: true

# PhishCheckJob now runs at priority 5, after reports. The checks already
# waiting keep priority 0, so the thousands a feed sync queued would still go
# before every report case. This gives them the new priority.
class PutWaitingChecksAfterReports < ActiveRecord::Migration[8.1]
  CHECK_JOB = "PhishCheckJob"
  CHECK_PRIORITY = 5
  EXECUTIONS = %w[
    solid_queue_ready_executions solid_queue_scheduled_executions solid_queue_blocked_executions
  ].freeze

  # Strong Migrations cannot read execute. These are row updates on the queue
  # tables, with no lock beyond the rows they change.
  def up
    safety_assured do
      check_job = connection.quote(CHECK_JOB)

      execute <<~SQL
        UPDATE solid_queue_jobs SET priority = #{CHECK_PRIORITY}
        WHERE finished_at IS NULL AND class_name = #{check_job} AND priority = 0
      SQL

      EXECUTIONS.each do |table|
        execute <<~SQL
          UPDATE #{table} AS e SET priority = #{CHECK_PRIORITY}
          FROM solid_queue_jobs AS j
          WHERE j.id = e.job_id AND j.class_name = #{check_job} AND e.priority = 0
        SQL
      end
    end
  end

  # The old priority would put checks before reports again.
  def down; end
end
