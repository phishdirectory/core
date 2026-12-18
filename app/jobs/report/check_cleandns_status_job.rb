# frozen_string_literal: true

module Report
  # Polls CleanDNS for progress on one submission, once a day, until it is
  # resolved or a month has passed since it was sent.
  class CheckCleandnsStatusJob < ApplicationJob
    queue_as QUEUE_MAINTENANCE

    INTERVAL = 24.hours
    MAX_CHECK_DAYS = 30

    def perform(submission_id)
      submission = Report::Submission.find_by(id: submission_id)
      return unless submission && Report::Submission::AWAITING_REPLY.include?(submission.status)
      return if submission.sent_at && submission.sent_at < MAX_CHECK_DAYS.days.ago

      begin
        statuses = Report::ApiSubmissionService.new(submission).cleandns_statuses
        submission.progress!(Report::Submission.stage_in(statuses))
      rescue Report::BaseService::ServiceError => e
        logger.error("[Report::CheckCleandnsStatusJob] Could not check #{submission.public_id}: #{e.message}")
      end

      self.class.set(wait: INTERVAL).perform_later(submission_id) unless submission.resolved?
    end
  end
end
