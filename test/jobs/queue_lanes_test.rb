# frozen_string_literal: true

require "test_helper"

# A backlog of report jobs or vendor retries once held up checks and feed
# syncs, because one worker ran every queue in order of age.
class QueueLanesTest < ActiveSupport::TestCase
  setup do
    config = ActiveSupport::ConfigurationFile.parse(Rails.root.join("config/queue.yml"))
    @fast_lane, @catch_all = config.fetch("production").fetch("workers")
  end

  test "the first worker runs checks and feed syncs and never reports or retries" do
    assert_equal %w[critical webhooks emails maintenance default], @fast_lane["queues"]
    assert_includes @fast_lane["queues"], PhishCheckJob.new.queue_name
    assert_includes @fast_lane["queues"], SinkingYachtsSyncJob.new.queue_name
    assert_includes @fast_lane["queues"], FishFishSyncJob.new.queue_name
  end

  test "every job runs in the first worker or is a report or a retry" do
    Rails.application.eager_load!
    lanes = @fast_lane["queues"] + %w[reports low_priority]

    ApplicationJob.descendants.each do |job|
      queue = job.new.queue_name
      assert_includes lanes, queue, "#{job.name} runs in #{queue}, which only the second worker takes"
    end
  end

  test "the second worker runs every queue" do
    assert_equal "*", @catch_all["queues"]
  end

  test "report jobs run in the reports queue" do
    [ Report::CreateCaseJob, Report::ProcessCaseJob, Report::SubmitReportJob,
      Report::GeneratePdfJob, Report::CheckCleandnsStatusJob ].each do |job|
      assert_equal "reports", job.new.queue_name, job.name
    end
  end

  test "checks go after reports and before vendor retries in the second worker" do
    assert_operator Report::CreateCaseJob.new.priority.to_i, :<, PhishCheckJob.new.priority
    assert_operator PhishCheckJob.new.priority, :<, PhishServiceRetryJob.new.priority
  end

  test "vendor retries go after everything else in the second worker" do
    assert_equal ApplicationJob::LOW_PRIORITY, PhishServiceRetryJob.new.priority
    assert_nil Report::SubmitReportJob.new.priority
  end

  # A scan collected after its MAX_DELAY is dropped, so it must not wait
  # behind a report backlog.
  test "scan collection runs with the checks in the first worker" do
    assert_includes @fast_lane["queues"], PhishScanCollectJob.new.queue_name
  end

  test "bulk imports keep the default priority" do
    assert_nil BulkDomainImportJob.new.priority
  end
end
