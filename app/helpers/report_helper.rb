# frozen_string_literal: true

# Badge tones for the abuse reporting pages, so every admin page colours a
# state the same way. See shared/_badge.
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

  # Keys are Report::AbuseContact contact types.
  CONTACT_TYPE_TONES = {
    "registrar" => :info,
    "hosting" => :accent,
    "security_vendor" => :success,
    "other" => :neutral
  }.freeze

  # Keys are Report::CaseEmail directions.
  DISPUTE_STATUS_TONES = {
    "under_review" => :warning,
    "upheld" => :neutral,
    "overturned" => :success,
    "dismissed" => :neutral
  }.freeze

  EMAIL_DIRECTION_TONES = {
    "inbound" => :success,
    "outbound" => :info
  }.freeze

  def contact_type_tone(contact_type)
    CONTACT_TYPE_TONES.fetch(contact_type.to_s, :neutral)
  end

  def email_direction_tone(direction)
    EMAIL_DIRECTION_TONES.fetch(direction.to_s, :neutral)
  end

  def contact_type_badge(contact)
    render "shared/badge", label: contact.contact_type.titleize, tone: contact_type_tone(contact.contact_type)
  end

  def email_direction_badge(email)
    render "shared/badge", label: email.direction.titleize, tone: email_direction_tone(email.direction)
  end

  # Active or inactive, and trusted when the contact is a trusted reporter.
  def contact_status_badges(contact)
    badges = [ render("shared/badge", label: contact.active? ? "Active" : "Inactive", tone: contact.active? ? :success : :neutral) ]
    badges << render("shared/badge", label: "Trusted", tone: :warning) if contact.trusted_reporter?
    safe_join(badges, " ")
  end

  def case_status_badge(report_case)
    render "shared/badge", label: report_case.status.titleize, tone: CASE_STATUS_TONES.fetch(report_case.status, :neutral)
  end

  def dispute_status_badge(dispute)
    render "shared/badge", label: dispute.status.humanize, tone: DISPUTE_STATUS_TONES.fetch(dispute.status, :neutral)
  end

  def submission_status_badge(submission)
    render "shared/badge", label: submission.status.titleize, tone: SUBMISSION_STATUS_TONES.fetch(submission.status, :neutral)
  end

  def case_status_options
    Report::Case.aasm.states.map { |state| [ state.name.to_s.titleize, state.name.to_s ] }
  end

  def contact_type_options
    Report::AbuseContact.contact_types.keys.map { |type| [ type.titleize, type ] }
  end
end
