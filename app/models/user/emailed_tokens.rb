# frozen_string_literal: true

# The single-use links mailed to a user: magic link sign-in, email
# confirmation and password reset.
#
# Only a digest of each token is stored, in <kind>_token_digest, so read access
# to the users table is not account takeover. The raw token exists only in the
# call that issues it: UserMailer issues the token while it renders the mail.
# Redeeming a token clears its digest, which is what makes it single use.
module User::EmailedTokens
  extend ActiveSupport::Concern

  # ttl:        how long a token stays valid
  # mail:       the UserMailer action that sends it
  # sent_at:    column stamped when the token is issued
  # expires_at: column holding the expiry, where the kind has one
  # redeemed_at: column stamped when the token is redeemed, where it has one
  Kind = Data.define(:ttl, :mail, :sent_at, :expires_at, :redeemed_at)

  KINDS = {
    magic_link: Kind.new(
      ttl: 15.minutes, mail: :magic_link,
      sent_at: :magic_link_token_sent_at, expires_at: :magic_link_expires_at, redeemed_at: :magic_link_used_at
    ),
    confirmation: Kind.new(
      ttl: 24.hours, mail: :email_confirmation,
      sent_at: :confirmation_sent_at, expires_at: nil, redeemed_at: :confirmed_at
    ),
    password_reset: Kind.new(
      ttl: 2.hours, mail: :password_reset,
      sent_at: :password_reset_sent_at, expires_at: :password_reset_expires_at, redeemed_at: nil
    )
  }.freeze

  included do
    KINDS.each_key do |kind|
      validates digest_column(kind), uniqueness: true, allow_nil: true
    end
  end

  class_methods do
    def find_by_token(kind, raw_token)
      return nil if raw_token.blank?

      find_by(digest_column(kind) => SecretDigest.call(raw_token))
    end

    def digest_column(kind)
      KINDS.fetch(kind)
      :"#{kind}_token_digest"
    end
  end

  # Queues the mail that issues a new token of this kind. The job carries the
  # user only, never a token.
  def send_token(kind)
    UserMailer.with(user: self).public_send(KINDS.fetch(kind).mail).deliver_later
  end

  # Returns the raw token. Callers other than UserMailer are tests.
  def issue_token!(kind)
    spec = KINDS.fetch(kind)
    raw_token = SecureRandom.urlsafe_base64(32)

    self[self.class.digest_column(kind)] = SecretDigest.call(raw_token)
    self[spec.sent_at] = Time.current
    self[spec.expires_at] = spec.ttl.from_now if spec.expires_at
    save!
    raw_token
  end

  def token_valid?(kind)
    self[self.class.digest_column(kind)].present? && token_expires_at(kind)&.future? && !token_redeemed?(kind)
  end

  # Spends the token and saves +changes+ with it, in one write. Returns false,
  # and changes nothing, if the token is not valid or the record does not
  # save (a password reset with a weak password, say).
  #
  # The digest is cleared with a conditional UPDATE first, so of two requests
  # that redeem the same token at once, only one matches the row.
  def redeem_token(kind, **changes)
    return false unless token_valid?(kind)

    spec = KINDS.fetch(kind)
    column = self.class.digest_column(kind)
    redeemed = false

    transaction(requires_new: true) do
      claimed = self.class.where(id: id, column => self[column]).update_all(column => nil) == 1
      raise ActiveRecord::Rollback unless claimed

      assign_attributes(changes)
      self[column] = nil
      self[spec.redeemed_at] = Time.current if spec.redeemed_at
      raise ActiveRecord::Rollback unless save

      redeemed = true
    end

    # The rollback undid the database write, not the record in memory.
    restore_attributes unless redeemed
    redeemed
  end

  private

  # Redeeming clears the digest, but magic links redeemed before that rule
  # kept theirs and only got magic_link_used_at. A redemption after the
  # token was issued spends it.
  def token_redeemed?(kind)
    spec = KINDS.fetch(kind)
    redeemed_at = spec.redeemed_at && self[spec.redeemed_at]
    redeemed_at.present? && self[spec.sent_at].present? && redeemed_at > self[spec.sent_at]
  end

  def token_expires_at(kind)
    spec = KINDS.fetch(kind)
    spec.expires_at ? self[spec.expires_at] : self[spec.sent_at]&.+(spec.ttl)
  end
end
