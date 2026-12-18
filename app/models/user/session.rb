# frozen_string_literal: true

class User::Session < ApplicationRecord
  include ThrottledTouch

  self.table_name = "user_sessions"

  # The key in the Rails cookie session that holds the session token.
  COOKIE_KEY = :session_token

  # Signed-out and expired sessions are kept this long for the audit trail.
  RETENTION = 30.days

  belongs_to :user
  belongs_to :impersonator, class_name: "User", foreign_key: :impersonated_by_id, optional: true

  has_encrypted :session_token
  blind_index :session_token

  geocoded_by :ip do |session, results|
    if geo = results.first
      session.latitude = geo.latitude
      session.longitude = geo.longitude
    end
  end

  before_validation :generate_session_token, on: :create
  before_validation :set_expiration, on: :create
  after_validation :geocode, if: ->(s) { s.ip.present? && s.ip_changed? }

  validates :session_token, presence: true
  validates :expiration_at, presence: true

  scope :active, -> { where(signed_out_at: nil).where("expiration_at > ?", Time.current) }

  def active?
    signed_out_at.nil? && expiration_at > Time.current
  end

  def signed_out?
    signed_out_at.present?
  end

  def impersonated?
    impersonated_by_id.present?
  end

  def touch_last_seen
    touch_throttled(:last_seen_at)
  end

  def sign_out!
    update!(signed_out_at: Time.current)
  end

  def self.find_by_token(token)
    return nil if token.blank?

    find_by(session_token_bidx: generate_session_token_bidx(token))
  end

  # The active session for a token, without recording the visit.
  def self.find_active(token)
    session = find_by_token(token)
    session if session&.active?
  end

  def self.authenticate(token)
    find_active(token)&.tap(&:touch_last_seen)
  end

  def self.from_cookie(rails_session)
    authenticate(rails_session[COOKIE_KEY])
  end

  # Signs out sessions that expired without a sign out, and deletes sessions
  # signed out longer ago than RETENTION. Returns both counts.
  def self.clean_up!
    now = Time.current
    expired_count = where(signed_out_at: nil).where(expiration_at: ...now).update_all(signed_out_at: now)
    deleted_count = where(signed_out_at: ...RETENTION.ago).delete_all
    { expired: expired_count, old: deleted_count }
  end

  def self.create_for_user(user, ip: nil, device_info: nil, impersonator: nil)
    create!(user: user, ip: ip, device_info: device_info, impersonator: impersonator)
  end

  private

  def generate_session_token
    self.session_token ||= SecureRandom.urlsafe_base64(32)
  end

  def set_expiration
    self.expiration_at ||= user.session_duration_seconds.seconds.from_now
  end
end
