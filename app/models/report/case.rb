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

  has_paper_trail

  has_one_attached :manual_review_pdf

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

  has_many :abuse_contacts, through: :submissions

  validates :case_number, presence: true, uniqueness: true
  validates :confidence_at_creation, presence: true,
            numericality: { greater_than_or_equal_to: 0, less_than_or_equal_to: 1 }
  validates :reportable_type, inclusion: { in: %w[Phish::Domain Phish::Url] }

  # Every case that is not resolved is still being worked, so a new case for
  # the same site would only send the same reports again.
  scope :unresolved, -> { where.not(status: "resolved") }
  scope :needs_manual_review, -> { where(requires_manual_review: true) }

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

    event :escalate do
      transitions from: %i[pending submitting awaiting_response partially_resolved], to: :escalated
    end
  end

  # Takes the recipients of an inbound email.
  def self.find_by_address(addresses)
    case_number = Array(addresses).lazy.filter_map { |address| address.to_s[INBOUND_ADDRESS, 1] }.first
    find_by_flake_id(case_number)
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
      resolve! if may_resolve?
    elsif submissions.resolved.exists?
      partial_resolve! if may_partial_resolve?
    elsif submissions.undelivered.none? && submissions.awaiting_reply.exists?
      await_responses! if may_await_responses?
    end
  end

  def mark_for_manual_review!(reason)
    update!(
      requires_manual_review: true,
      notes: [ notes, "Manual review required: #{reason}" ].compact.join("\n")
    )
  end
end
