# frozen_string_literal: true

# One report that somebody sent us from outside the app, such as a post in the
# Discord #report forum. The values found in it go through the normal check,
# and a phishing verdict opens a case the usual way. Nothing here opens a case
# from what a person wrote.
class Report::Intake < ApplicationRecord
  self.table_name = "report_intakes"

  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "rpi"

  SOURCES = %w[discord].freeze

  # checking: the values are being checked and the reply is still owed.
  # answered: the reply was sent.
  # empty:    nothing checkable was found; the reply said so.
  # ignored:  a bot wrote it, the post was gone or closed to us, it was older
  #           than a day, or its author sent too many posts. No reply.
  STATUSES = %w[checking answered empty ignored].freeze

  MAX_BODY_LENGTH = 2000
  MAX_OBSERVABLES = 10

  validates :source, inclusion: { in: SOURCES }
  validates :status, inclusion: { in: STATUSES }
  validates :external_id, presence: true, uniqueness: { scope: :source }

  normalizes :body, with: ->(body) { body.to_s.truncate(MAX_BODY_LENGTH) }

  scope :awaiting_reply, -> { where(status: %w[checking empty], replied_at: nil) }

  # The record of each value, in the order they were found. A value whose
  # record is gone is left out.
  def records
    observables.filter_map do |entry|
      model = Phish::Observable.kinds[entry["kind"]]
      model&.kept&.find_by(model.observed_attribute => entry["value"])
    end
  end
end
