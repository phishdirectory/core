# frozen_string_literal: true

class Report::Case < ApplicationRecord
  self.table_name = "report_cases"

  include AASM
  include SoftDeletable
  include EncodedIds::UuidIdentifiable
  include FlakeIdentifiable

  set_public_id_prefix "rpc"
  set_flake_prefix "case"
  set_flake_column :case_number

  # The address a case is CC'd and replied to on. Flake ids are lowercase
  # base36, so the address survives mail systems that change its case.
  INBOUND_ADDRESS = /\A(#{flake_prefix}_[a-z0-9]+)@#{Regexp.escape(Report::Identity::CASES_DOMAIN)}\z/i

  # 128 random bits, as 32 hex characters. The token is the only credential
  # for the public evidence page.
  PUBLIC_TOKEN_BYTES = 16
  PUBLIC_TOKEN_FORMAT = /\A\h{#{PUBLIC_TOKEN_BYTES * 2}}\z/

  # The page's path in logs and error reports; the first group is kept.
  PUBLIC_PATH = %r{(/case/)\h{#{PUBLIC_TOKEN_BYTES * 2}}}

  # A version would keep every token the case ever had.
  has_paper_trail skip: [ :public_token ]

  has_one_attached :manual_review_pdf

  before_validation :generate_public_token

  belongs_to :reportable, polymorphic: true
  belongs_to :verdict_snapshot, class_name: "Verdict"

  has_many :submissions, class_name: "Report::Submission",
           foreign_key: :case_id,
           dependent: :destroy,
           inverse_of: :case,
           counter_cache: :submissions_count

  has_many :emails, class_name: "Report::CaseEmail",
           foreign_key: :case_id,
           dependent: :destroy,
           inverse_of: :case

  has_many :disputes, class_name: "Report::CaseDispute",
           foreign_key: :case_id,
           dependent: :destroy,
           inverse_of: :case

  has_many :abuse_contacts, through: :submissions

  validates :case_number, presence: true, uniqueness: true
  validates :public_token, presence: true, uniqueness: true
  validates :confidence_at_creation, presence: true,
            numericality: { greater_than_or_equal_to: 0, less_than_or_equal_to: 1 }
  validates :reportable_type, inclusion: { in: %w[Phish::Domain Phish::Url] }

  # Every case that is not resolved is still being worked, so a new case for
  # the same site would only send the same reports again.
  scope :unresolved, -> { where.not(status: "resolved") }
  scope :needs_manual_review, -> { where(requires_manual_review: true) }
  scope :disputed, -> { where(id: Report::CaseDispute.under_review.select(:case_id)) }

  # Matches the case number, or the domain or URL the case reports.
  scope :search, ->(term) {
    joins(<<~SQL.squish)
      LEFT JOIN phish_domains ON phish_domains.id = report_cases.reportable_id
        AND report_cases.reportable_type = 'Phish::Domain'
      LEFT JOIN phish_urls ON phish_urls.id = report_cases.reportable_id
        AND report_cases.reportable_type = 'Phish::Url'
    SQL
      .where("report_cases.case_number ILIKE :q OR phish_domains.domain ILIKE :q OR phish_urls.url ILIKE :q",
             q: "%#{sanitize_sql_like(term)}%")
  }

  aasm column: :status do
    state :pending, initial: true
    state :submitting
    state :awaiting_response
    state :partially_resolved
    state :resolved
    state :escalated

    after_all_events :update_activity!

    event :start_submitting do
      transitions from: :pending, to: :submitting
      after { update!(first_submitted_at: Time.current) }
    end

    event :await_responses do
      transitions from: :submitting, to: :awaiting_response
    end

    event :partial_resolve do
      transitions from: %i[submitting awaiting_response], to: :partially_resolved
    end

    event :resolve do
      transitions from: %i[awaiting_response partially_resolved escalated], to: :resolved
      after { update!(resolved_at: Time.current) }
    end

    # A dispute showed the classification was wrong, whatever the case had
    # sent so far.
    event :withdraw do
      transitions from: %i[pending submitting awaiting_response partially_resolved escalated], to: :resolved
      after { update!(resolved_at: Time.current) }
    end

    event :escalate do
      transitions from: %i[pending submitting awaiting_response partially_resolved], to: :escalated
    end
  end

  # Escalates the case for a staff member and emails the team. The caller
  # sets PaperTrail.request.whodunnit: the controllers do it, and a tool
  # must do it too.
  #
  # The case row is locked, so two calls at once escalate the case once and
  # send one email.
  #
  # @param user [User] the staff member, named in the email
  # @return [Boolean] false when the case cannot be escalated
  def escalate_by!(user)
    reason = "Manual escalation by #{user.pd_id}"
    escalated = with_lock do
      next false unless may_escalate?

      escalate!
      true
    end
    return false unless escalated

    Report::TeamNotificationMailer.with(case: self, reason: reason).case_escalated.deliver_later
    true
  end

  # Resolves the case for a staff member. The caller sets
  # PaperTrail.request.whodunnit.
  #
  # The case row is locked, so a resolve and an escalation at the same time
  # do not overwrite each other, and two calls resolve the case once.
  #
  # @return [Boolean] false when the case cannot be resolved
  def resolve_with_lock!
    with_lock do
      next false unless may_resolve?

      resolve!
      true
    end
  end

  # Sends a failed submission of this case again. The caller sets
  # PaperTrail.request.whodunnit, so the version records who asked for it.
  #
  # The submission row is locked, so two calls at once queue one job.
  #
  # @param submission_public_id [String] the public ID of a submission of this case
  # @raise [ActiveRecord::RecordNotFound] when the submission is not of this case
  # @return [Boolean] false when the submission cannot be retried
  def retry_submission_by!(submission_public_id)
    submission = submissions.find_by_public_id!(submission_public_id)
    retried = submission.with_lock do
      next false unless submission.may_retry_submission?

      submission.retry_submission!
      true
    end
    return false unless retried

    Report::SubmitReportJob.perform_later(submission.id)
    true
  end

  # Takes the recipients of an inbound email.
  def self.find_by_address(addresses)
    case_number = Array(addresses).lazy.filter_map { |address| address.to_s[INBOUND_ADDRESS, 1] }.first
    find_by_flake_id(case_number)
  end

  def self.generate_public_token
    SecureRandom.hex(PUBLIC_TOKEN_BYTES)
  end

  # Nil for anything that is not a well-formed token, so a malformed one
  # never reaches the database.
  def self.find_by_public_token(token)
    token = token.to_s
    find_by(public_token: token) if token.match?(PUBLIC_TOKEN_FORMAT)
  end

  def domain_name
    reportable&.domain
  end

  def url_value
    reportable&.url if reportable.is_a?(Phish::Url)
  end

  # CC'd on every report so that replies thread back onto the case.
  def email_address
    "#{case_number}@#{Report::Identity::CASES_DOMAIN}"
  end

  # The evidence page we send to registrars, hosts and vendors. It is kept
  # apart from case_number so the link can be rotated without changing the
  # reference printed on every report.
  def public_url
    ensure_public_token!
    Rails.application.routes.url_helpers.public_case_url(public_token, host: Rails.application.config.x.app_host)
  end

  # A mistaken report stops being public once its site is removed, cleared
  # or put on the protected list. A URL case also stops when its domain is
  # cleared or protected, because an admin clears the domain, not each URL.
  def public_page_visible?
    record = reportable
    return false if record.nil? || record.discarded? || cleared?(record)
    return true unless record.is_a?(Phish::Url) && record.domain.present?

    site = Phish::Domain.find_by(domain: Phish::Domain.normalize(record.domain))
    site ? !cleared?(site) : Phish::Domain.protection_for(record.domain).nil?
  end

  # A row written by code that predates the token has none until it is saved.
  def ensure_public_token!
    return if public_token.present?

    generate_public_token
    update_columns(public_token: public_token) if persisted?
  end

  def rotate_public_token!
    update!(public_token: self.class.generate_public_token)
  end

  # The verdict snapshot does not copy the scam classification, so the
  # reported record's own classification fills in.
  def scam_category
    verdict_snapshot&.scam_category.presence || reportable.try(:scam_category).presence
  end

  def scam_subcategory
    return verdict_snapshot.scam_subcategory.presence if verdict_snapshot&.scam_category.present?

    reportable.try(:scam_subcategory).presence
  end

  # What every submission of this case reports. The facts come from the
  # verdict snapshot taken when the case opened, not the live verdict.
  def report_payload(**extra)
    {
      domain: domain_name,
      url: url_value,
      classification: verdict_snapshot&.classification,
      confidence: confidence_at_creation,
      sources: verdict_snapshot&.sources || [],
      detected_at: verdict_snapshot&.created_at&.iso8601,
      case_reference: case_number,
      scam_category: scam_category,
      scam_subcategory: scam_subcategory,
      reporter: Report::Identity::ORG,
      reporter_email: email_address,
      **extra
    }.compact
  end

  def add_submission!(contact, depends_on: nil, **extra)
    submissions.create!(
      abuse_contact: contact,
      payload: report_payload(**shortened_link_facts(contact), **extra),
      depends_on_submission: depends_on
    )
  end

  # A shortened link has two sites in it. The shortener hears about its own
  # link and where it leads. Everyone else hears about the destination, which
  # is the site they run, and the link that led there.
  def shortened_link_facts(contact)
    destination = reportable.try(:expanded_url)
    return {} if destination.blank? || !reportable.shortened?
    return { destination_url: destination } if contact.matches_hostname?([ reportable.domain ])

    { domain: reportable.destination_domain, url: destination, shortened_url: reportable.url }
  end

  def update_activity!
    update!(last_activity_at: Time.current)
  end

  # Moves the case along as its submissions settle. Called after every
  # submission state change.
  def update_status_from_submissions!
    return if resolved? || escalated?

    if submissions.unfinished.none?
      # SubmitReportJob skipped the last reports because the site is protected.
      if site_protected?
        withdraw! if may_withdraw?
      elsif may_resolve?
        resolve!
      end
    elsif submissions.resolved.exists?
      partial_resolve! if may_partial_resolve?
    elsif submissions.undelivered.none? && submissions.awaiting_reply.exists?
      await_responses! if may_await_responses?
    end
  end

  # Someone disputes the classification and a person has not decided yet.
  # A dispute holds nothing: reports keep going out while the team reviews
  # it, so that one email cannot delay a takedown.
  def disputed?
    disputes.under_review.exists?
  end

  # Stops a case whose classification was wrong. The reported record is
  # protected, which makes SubmitReportJob skip every report not sent yet,
  # and the case is resolved. Reports already sent stay sent.
  def withdraw_after_dispute!(user:, reason:)
    protect_reportable!(user: user, reason: reason)
    # A pending report has no job running. A queued one may be in the middle
    # of its delivery, so its job skips it on its next run.
    submissions.pending.find_each(&:skip!)

    reload
    withdraw! if may_withdraw?
  end

  # The reported record is protected, or the domain of a reported URL is:
  # nothing about it may be reported.
  def site_protected?
    record = reportable
    return true if record.nil? || record.protected?
    return false unless record.is_a?(Phish::Url) && record.domain.present?

    Phish::Domain.protection_for(record.domain).present?
  end

  def mark_for_manual_review!(reason)
    update!(
      requires_manual_review: true,
      notes: [ notes, "Manual review required: #{reason}" ].compact.join("\n")
    )
  end

  private

  def generate_public_token
    self.public_token ||= self.class.generate_public_token
  end

  def protect_reportable!(user:, reason:)
    record = reportable
    return if record.nil? || record.protected?

    # A savepoint, so that a protection someone else added at the same moment
    # does not abort the caller's transaction. Either way the site is protected.
    Phish::Protection.transaction(requires_new: true) do
      Phish::Protection.create!(
        protectable_type: record.class.name,
        protectable_value: record.observed_value,
        protected_by: user,
        reason: reason
      )
    end
  rescue ActiveRecord::RecordNotUnique
    nil
  end

  def cleared?(record)
    %w[clean protected].include?(record.classification) || record.protected?
  end
end
