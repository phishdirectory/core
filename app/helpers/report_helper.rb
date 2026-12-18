# frozen_string_literal: true

# Badge tones for report case and submission states, so every admin page
# colours a state the same way. See shared/_badge.
module ReportHelper
  CASE_STATUS_TONES = {
    "pending" => :neutral,
    "submitting" => :info,
    "awaiting_response" => :warning,
    "partially_resolved" => :success,
    "resolved" => :success,
    "escalated" => :danger
  }.freeze

  SUBMISSION_STATUS_TONES = {
    "pending" => :neutral,
    "queued" => :info,
    "sent" => :accent,
    "acknowledged" => :success,
    "resolved" => :success,
    "failed" => :danger,
    "skipped" => :neutral
  }.freeze

  def case_status_badge(report_case)
    render "shared/badge", label: report_case.status.titleize, tone: CASE_STATUS_TONES.fetch(report_case.status, :neutral)
  end

  def submission_status_badge(submission)
    render "shared/badge", label: submission.status.titleize, tone: SUBMISSION_STATUS_TONES.fetch(submission.status, :neutral)
  end

  def case_status_options
    Report::Case.aasm.states.map { |state| [ state.name.to_s.titleize, state.name.to_s ] }
  end
end
