# frozen_string_literal: true

# Someone who says a case flagged their site by mistake. The evidence page
# tells them to email the case address, and Report::CasesMailbox opens a
# dispute for each sender that is not an abuse desk we know.
#
# A dispute holds nothing: the case keeps reporting while the team reviews
# it, so that a phishing operator cannot delay a takedown with one email. A
# person closes it in one of three ways:
#
# - upheld: the classification stays, and the sender gets the reason.
# - overturned: the classification was wrong. The reported record is
#   protected, reports not sent yet are skipped, the case is resolved, and
#   the sender is told. Every other open dispute of the case closes with it.
# - dismissed: the email was not a dispute (an abuse desk writing from an
#   address we do not know, for example). Nobody is emailed.
#
# The From address of an email can be forged, so only a sender whose SPF
# passed (sender_verified) gets mail from us.
class Report::CaseDispute < ApplicationRecord
  self.table_name = "report_case_disputes"

  include AASM
  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "rcd"

  has_paper_trail

  # A reply to an overturned or dismissed dispute within this time joins it,
  # and does not open a new dispute. A reply to an upheld dispute opens a new
  # one: the upheld mail asks for new information, and it needs a review.
  FOLLOW_UP_WINDOW = 30.days
  FOLLOW_UP_STATUSES = %w[overturned dismissed].freeze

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

  # Puts the email on the sender's dispute: the open one, else one that was
  # overturned or dismissed in the last FOLLOW_UP_WINDOW, else a new one.
  # Returns the dispute and true when it is new.
  def self.open_or_continue!(report_case, email, verified: false)
    sender = email.from_address.to_s.strip.downcase
    from_sender = report_case.disputes.where(from_address: sender)
    dispute = from_sender.under_review.first ||
              from_sender.where(status: FOLLOW_UP_STATUSES, resolved_at: FOLLOW_UP_WINDOW.ago..)
                         .order(resolved_at: :desc).first
    opened = dispute.nil?
    dispute ||= report_case.disputes.create!(from_address: sender, sender_verified: verified)
    dispute.update!(sender_verified: true) if verified && !dispute.sender_verified?
    email.update!(dispute: dispute)

    [ dispute, opened ]
  rescue ActiveRecord::RecordNotUnique
    # Two emails from one sender arrived together and the other one opened
    # the dispute first.
    retry
  end

  # The classification stands. A verified sender gets the reason.
  def uphold_by!(user, note:)
    close!(:uphold!, user, note)
    Report::DisputeMailer.with(dispute: self).upheld.deliver_later if sender_verified?
  end

  # The classification was wrong. The case is withdrawn, and every open
  # dispute of the case closes as overturned. The note is for this sender
  # only, so the other disputes close without it.
  def overturn_by!(user, note: nil)
    others = []

    transaction do
      close!(:overturn!, user, note)
      others = self.case.disputes.under_review.where.not(id: id).to_a
      others.each { |other| other.send(:close!, :overturn!, user, nil) }
      self.case.withdraw_after_dispute!(user: user, reason: "Dispute #{public_id} from #{from_address} overturned case #{self.case.case_number}")
    end

    self.case.reportable&.enqueue_check
    [ self, *others ].select(&:sender_verified?).each do |dispute|
      Report::DisputeMailer.with(dispute: dispute).overturned.deliver_later
    end
  end

  # Not a dispute. Nobody is emailed.
  def dismiss_by!(user, note: nil)
    close!(:dismiss!, user, note)
  end

  # The email that opened the dispute, in the order we received them: the
  # sender's Date header can say anything.
  def first_email
    emails.min_by(&:created_at)
  end

  private

  # Locks the case, then the dispute, in that order for every close, so two
  # closes on one case wait for each other and cannot deadlock. The second
  # close of the same dispute gets AASM::InvalidTransition.
  def close!(event, user, note)
    transaction do
      self.case.lock!
      lock!
      public_send(event)
      update!(resolved_by: user, resolved_at: Time.current, resolution_note: note.presence)
    end
  end
end
