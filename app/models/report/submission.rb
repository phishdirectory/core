# frozen_string_literal: true

class Report::Submission < ApplicationRecord
  self.table_name = "report_submissions"

  include AASM
  include SoftDeletable
  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "rsb"

  has_paper_trail

  # Waits before the next attempt, indexed by attempts already made.
  RETRY_DELAYS = [ 1.minute, 5.minutes, 15.minutes, 1.hour, 4.hours ].freeze

  # Not sent yet: a delivery job will still try it.
  UNDELIVERED = %w[pending queued].freeze
  # Sent, and the recipient may still reply with progress.
  AWAITING_REPLY = %w[sent acknowledged].freeze
  # Nothing more will happen to it.
  FINISHED = %w[resolved failed skipped].freeze

  # What a recipient's reply or status says about a report, most advanced
  # stage first. One vocabulary for replies by email and CleanDNS statuses.
  STAGE_PATTERNS = {
    resolved: [
      /suspended/i, /terminated/i, /removed/i, /taken.*down/i, /action.*taken/i,
      /resolved/i, /domain.*deleted/i
    ],
    acknowledged: [
      /received/i, /ticket.*created/i, /case.*opened/i, /thank.*for.*report/i,
      /investigating/i, /looking.*into/i, /will.*review/i,
      /with target/i, /escalated/i, /processing/i, /forwarded/i
    ]
  }.freeze

  belongs_to :case, class_name: "Report::Case", counter_cache: true
  belongs_to :abuse_contact, class_name: "Report::AbuseContact"
  belongs_to :depends_on_submission, class_name: "Report::Submission", optional: true

  has_many :dependent_submissions, class_name: "Report::Submission",
           foreign_key: :depends_on_submission_id,
           dependent: :nullify,
           inverse_of: :depends_on_submission

  has_many :emails, class_name: "Report::CaseEmail",
           foreign_key: :submission_id,
           dependent: :nullify,
           inverse_of: :submission

  validates :case_id, uniqueness: {
    scope: :abuse_contact_id,
    conditions: -> { kept },
    message: "already has a submission to this contact"
  }

  scope :undelivered, -> { where(status: UNDELIVERED) }
  scope :awaiting_reply, -> { where(status: AWAITING_REPLY) }
  scope :unfinished, -> { where.not(status: FINISHED) }
  scope :ready_to_send, -> {
    pending.left_joins(:depends_on_submission)
           .where(depends_on_submission_id: nil)
           .or(
             pending.left_joins(:depends_on_submission)
                    .where.not(depends_on_submission: { status: UNDELIVERED })
           )
  }
  scope :by_priority, -> { joins(:abuse_contact).order("report_abuse_contacts.priority ASC") }

  aasm column: :status do
    state :pending, initial: true
    state :queued
    state :sent
    state :acknowledged
    state :resolved
    state :failed
    state :skipped

    after_all_events :update_case!

    event :enqueue do
      transitions from: :pending, to: :queued
      after { update!(queued_at: Time.current) }
    end

    event :mark_sent do
      transitions from: :queued, to: :sent
      after do
        update!(sent_at: Time.current, last_error: nil, next_retry_at: nil)
        abuse_contact.record_submission_sent!
      end
    end

    event :acknowledge do
      transitions from: :sent, to: :acknowledged
      after do
        update!(acknowledged_at: Time.current)
        abuse_contact.record_acknowledgment!
      end
    end

    event :mark_resolved do
      transitions from: %i[sent acknowledged], to: :resolved
      after { update!(resolved_at: Time.current) }
    end

    event :fail do
      transitions from: %i[pending queued sent], to: :failed
    end

    event :skip do
      transitions from: %i[pending queued], to: :skipped
    end

    event :retry_submission do
      transitions from: :failed, to: :pending
      after { update!(attempts: 0, last_error: nil, next_retry_at: nil) }
    end
  end

  # The furthest stage any of the texts reports, or nil.
  #
  # @param texts [Array<String>] reply subject and body, or vendor statuses
  # @return [Symbol, nil] :resolved or :acknowledged
  def self.stage_in(texts)
    text = Array(texts).compact.join(" ")

    STAGE_PATTERNS.find { |_stage, patterns| patterns.any? { |pattern| text.match?(pattern) } }&.first
  end

  def undelivered?
    UNDELIVERED.include?(status)
  end

  # A dependency holds a submission back only while it is still being sent.
  # Once it settles, sent or not, the dependent goes out.
  def dependency_satisfied?
    depends_on_submission.nil? || !depends_on_submission.undelivered?
  end

  def report_payload
    Report::Payload.new(payload.presence || self.case.report_payload)
  end

  # Moves the submission forward on a sign of progress from the recipient.
  # It never moves backward, and a resolution counts as the reply that
  # acknowledges the report.
  def progress!(stage)
    acknowledge! if stage && may_acknowledge?
    mark_resolved! if stage == :resolved && may_mark_resolved?
  end

  def start_attempt!
    update!(attempts: attempts + 1, last_attempt_at: Time.current)
  end

  # Records a failed attempt. Schedules the next one, or fails the
  # submission once the attempts run out.
  #
  # @param retry_in [ActiveSupport::Duration, nil] wait the recipient asked for
  def record_failure!(error, retry_in: nil)
    if attempts < max_attempts
      delay = retry_in || RETRY_DELAYS[(attempts - 1).clamp(0, RETRY_DELAYS.size - 1)]
      update!(last_error: error, next_retry_at: delay.from_now)
    else
      update!(last_error: error, next_retry_at: nil)
      fail!
    end
  end

  # @param body [String, Hash, Array, nil] the recipient's response
  def record_response!(status_code:, body:)
    body = body.to_json unless body.nil? || body.is_a?(String)

    update!(response_status_code: status_code, response_body: body&.truncate(50_000))
  end

  private

  def update_case!
    self.case.update_activity!
    self.case.update_status_from_submissions!
  end
end
