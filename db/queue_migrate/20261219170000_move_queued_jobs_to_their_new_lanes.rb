# frozen_string_literal: true

# Report jobs moved from the default and maintenance queues to their own
# reports queue, and PhishServiceRetryJob now runs at priority 10. Both apply
# only to jobs enqueued after the change, so the jobs already waiting would
# keep their old queue and priority: a backlog of slow report jobs would still
# hold up the checks in default, and a day of scheduled retries would still go
# before the reports. This moves the jobs that have not run yet.
class MoveQueuedJobsToTheirNewLanes < ActiveRecord::Migration[8.1]
  REPORT_JOBS = %w[
    Report::CreateCaseJob Report::ProcessCaseJob Report::SubmitReportJob
    Report::GeneratePdfJob Report::CheckCleandnsStatusJob
  ].freeze
  RETRY_JOB = "PhishServiceRetryJob"
  RETRY_PRIORITY = 10
  EXECUTIONS = %w[
    solid_queue_ready_executions solid_queue_scheduled_executions solid_queue_blocked_executions
  ].freeze

  # Strong Migrations cannot read execute. These are row updates on the queue
  # tables, with no lock beyond the rows they change.
  def up
    safety_assured do
      report_jobs = REPORT_JOBS.map { |name| connection.quote(name) }.join(", ")
      retry_job = connection.quote(RETRY_JOB)

      execute <<~SQL
        UPDATE solid_queue_jobs SET queue_name = 'reports'
        WHERE finished_at IS NULL AND class_name IN (#{report_jobs})
      SQL
      execute <<~SQL
        UPDATE solid_queue_jobs SET priority = #{RETRY_PRIORITY}
        WHERE finished_at IS NULL AND class_name = #{retry_job}
      SQL

      EXECUTIONS.each do |table|
        execute <<~SQL
          UPDATE #{table} AS e SET queue_name = 'reports'
          FROM solid_queue_jobs AS j
          WHERE j.id = e.job_id AND j.class_name IN (#{report_jobs})
        SQL
        execute <<~SQL
          UPDATE #{table} AS e SET priority = #{RETRY_PRIORITY}
          FROM solid_queue_jobs AS j
          WHERE j.id = e.job_id AND j.class_name = #{retry_job}
        SQL
      end
    end
  end

  # Jobs that already ran are gone, and the old lanes would block checks again.
  def down; end
end
