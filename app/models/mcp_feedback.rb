# frozen_string_literal: true

# A report from an MCP agent about the tools (pd_feedback, McpTools::Feedback):
# a wrong result, a missing field, a confusing description, an error, or a
# tool that does not exist.
#
# Reports of the same problem share a fingerprint, so /admin/mcp_feedbacks
# lists them as one group. An admin resolves a whole group. A new report with
# the fingerprint of a resolved group opens the group again.
#
# Agent text (summary, details, intent) comes from a model. Show it as plain
# text only.
class McpFeedback < ApplicationRecord
  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "mfb"

  CATEGORIES = %w[wrong_result missing_field confusing_description error missing_tool other].freeze

  SUMMARY_LENGTH = 120
  DETAILS_LENGTH = 2_000
  INTENT_LENGTH = 500

  # Reports a person can send in a rolling day.
  DAILY_LIMIT = 50

  belongs_to :user
  belongs_to :oauth_application, class_name: "Doorkeeper::Application", optional: true
  belongs_to :resolved_by, class_name: "User", optional: true

  before_validation :cut_text
  before_validation :set_fingerprint

  validates :category, inclusion: { in: CATEGORIES }
  validates :summary, presence: true
  validates :fingerprint, presence: true

  scope :unresolved, -> { where(resolved_at: nil) }

  # The group key: the first 8 hex characters of SHA-256 over
  # "category|tool|summary". The summary is in lowercase, with only letters,
  # digits and single spaces, so a change of case or punctuation gives the
  # same group.
  def self.fingerprint_for(category, tool, summary)
    Digest::SHA256.hexdigest("#{category}|#{tool}|#{plain_summary(summary)}").first(8)
  end

  # The summary in lowercase, with only letters, digits and single spaces.
  # It is empty for a summary of only punctuation.
  def self.plain_summary(summary)
    summary.to_s.downcase.gsub(/[^\p{L}\p{N}]+/, " ").strip
  end

  # Counts the recent reports of the person and creates the new one in one
  # transaction. A lock for the person, held until the transaction ends, makes
  # parallel calls wait, so they cannot all pass the limit. The lock does not
  # block other writes to the user row. Returns nil when the limit is reached.
  def self.create_within_limit!(user, **attributes)
    transaction do
      connection.execute("SELECT pg_advisory_xact_lock(hashtext(#{connection.quote("mcp_feedback:#{user.id}")}))")
      next if limit_reached?(user)

      create!(user: user, **attributes)
    end
  end

  # The person sent DAILY_LIMIT reports or more in the last 24 hours.
  def self.limit_reached?(user)
    where(user: user, created_at: 1.day.ago..).count >= DAILY_LIMIT
  end

  # Marks every open report of a group resolved. Returns the number of rows.
  def self.resolve_group!(fingerprint, by:)
    unresolved.where(fingerprint: fingerprint).update_all(resolved_at: Time.current, resolved_by_id: by.id,
                                                         updated_at: Time.current)
  end

  def resolved? = resolved_at.present?

  private

  def cut_text
    self.summary = summary.to_s.squish.first(SUMMARY_LENGTH)
    self.details = details&.strip&.first(DETAILS_LENGTH).presence
    self.intent = intent&.strip&.first(INTENT_LENGTH).presence
    self.tool = tool&.strip.presence
  end

  def set_fingerprint
    self.fingerprint = self.class.fingerprint_for(category, tool, summary)
  end
end
