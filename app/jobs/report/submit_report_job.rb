# frozen_string_literal: true

module Report
  # Delivers one submission to its abuse contact.
  #
  # This is the only place that decides what a delivery attempt means: the
  # channel classes only send, and the submission's state machine records the
  # outcome. A failed attempt is retried on the submission's own schedule,
  # not ActiveJob's, so the wait survives in the database.
  class SubmitReportJob < ApplicationJob
    queue_as QUEUE_REPORTS

    CHANNELS = {
      "email" => Report::EmailSubmissionService,
      "api" => Report::ApiSubmissionService,
      "web_form" => Report::WebFormSubmissionService
    }.freeze

    def perform(submission_id)
      submission = Report::Submission.find_by(id: submission_id)
      return unless submission&.undelivered?

      # A dispute overturned the case: the site is protected.
      if submission.case.site_protected?
        # A withdrawal can skip it between the read above and this line.
        return unless submission.reload.may_skip?

        submission.skip!
        logger.info("[Report::SubmitReportJob] Skipped #{submission.public_id}: the reported site is protected")
        return release_dependents(submission)
      end

      # The dependency's own delivery enqueues this job again once it settles.
      return unless submission.dependency_satisfied?

      submission.enqueue! if submission.pending?
      submission.start_attempt!
      channel = CHANNELS.fetch(submission.abuse_contact.method).new(submission)

      begin
        outcome = channel.deliver
      rescue StandardError => e
        record_failure(submission, channel, e)
      else
        outcome == :skipped ? submission.skip! : submission.mark_sent!
      end

      release_dependents(submission) unless submission.undelivered?
    end

    private

    def record_failure(submission, channel, error)
      logger.error("[Report::SubmitReportJob] Submission #{submission.public_id} failed: #{error.class} #{error.message}")
      submission.record_failure!(error.message, retry_in: error.try(:retry_after)&.seconds)

      if submission.failed?
        channel.permanently_failed(error)
      else
        self.class.set(wait_until: submission.next_retry_at).perform_later(submission.id)
      end
    end

    def release_dependents(submission)
      submission.dependent_submissions.pending.find_each do |dependent|
        self.class.perform_later(dependent.id)
      end
    end
  end
end
