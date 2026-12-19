# frozen_string_literal: true

# Someone who says a case flagged their site by mistake. The evidence page
# tells them to email the case address, and Report::CasesMailbox opens a
# dispute for each sender that is not one of our abuse contacts.
#
# While a dispute is under review, the case holds its new reports, for
# Report::Case::DISPUTE_HOLD at most (see Report::Case#reports_held_until).
# A person closes it in one of three ways:
#
# - upheld: the classification stays, the held reports go out, and the
#   sender gets the reason.
# - overturned: the classification was wrong. The reported record is
#   protected, unsent reports are dropped, the case is resolved and the
#   sender is told.
# - dismissed: the email was not a dispute (an abuse desk writing from an
#   address we do not know, for example). The held reports go out and
#   nobody is emailed.
class Report::CaseDispute < ApplicationRecord
  self.table_name = "report_case_disputes"

  include AASM
  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "rcd"

  has_paper_trail

  belongs_to :case, class_name: "Report::Case", inverse_of: :disputes
  belongs_to :resolved_by, class_name: "User", optional: true
  has_many :emails, class_name: "Report::CaseEmail",
           foreign_key: :dispute_id,
           inverse_of: :dispute,
           dependent: :nullify

  normalizes :from_address, with: ->(address) { address.strip.downcase }

  validates :from_address, presence: true

  aasm column: :status do
    state :under_review, initial: true
    state :upheld
    state :overturned
    state :dismissed

    event :uphold do
      transitions from: :under_review, to: :upheld
    end

    event :overturn do
      transitions from: :under_review, to: :overturned
    end

    event :dismiss do
      transitions from: :under_review, to: :dismissed
    end
  end

  # The open dispute of this sender on the case, or a new one. Returns the
  # dispute and true when it is new.
  def self.open_or_continue!(report_case, email)
    sender = email.from_address.to_s.strip.downcase
    dispute = report_case.disputes.under_review.find_by(from_address: sender)
    opened = dispute.nil?
    dispute ||= report_case.disputes.create!(from_address: sender)
    email.update!(dispute: dispute)

    [ dispute, opened ]
  rescue ActiveRecord::RecordNotUnique
    # Two emails from one sender arrived together and the other one opened
    # the dispute first.
    retry
  end

  # The classification stands. The held reports go out and the sender gets
  # the reason.
  def uphold_by!(user, note:)
    transaction do
      record_resolution!(user, note)
      uphold!
    end

    self.case.release_held_submissions!
    Report::DisputeMailer.with(dispute: self).upheld.deliver_later
  end

  # The classification was wrong: the case is withdrawn and the sender is
  # told. A new check records the protected verdict at once.
  def overturn_by!(user, note: nil)
    transaction do
      record_resolution!(user, note)
      overturn!
      self.case.withdraw!(user: user, reason: "Dispute #{public_id} from #{from_address} overturned case #{self.case.case_number}")
    end

    self.case.reportable.enqueue_check
    Report::DisputeMailer.with(dispute: self).overturned.deliver_later
  end

  # Not a dispute. The held reports go out and nobody is emailed.
  def dismiss_by!(user, note: nil)
    transaction do
      record_resolution!(user, note)
      dismiss!
    end

    self.case.release_held_submissions!
  end

  # The email that opened the dispute.
  def first_email
    emails.min_by { |email| email.received_at || email.created_at }
  end

  private

  def record_resolution!(user, note)
    update!(resolved_by: user, resolved_at: Time.current, resolution_note: note.presence)
  end
end
