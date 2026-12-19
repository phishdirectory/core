# frozen_string_literal: true

class User < ApplicationRecord
  include AASM
  include SoftDeletable
  include EncodedIds::UuidIdentifiable
  include User::EmailedTokens
  include ThrottledTouch

  set_public_id_prefix "usr"

  # PDU, one digit, then seven letters or digits: PDU5A1B2C3D.
  PD_ID_FORMAT = /\APDU\d[a-zA-Z0-9]{7}\z/

  # Profile photo variants and the square size, in pixels, of each.
  AVATAR_SIZES = { thumb: 100, medium: 200, large: 400 }.freeze

  # Every user attribute an API or identity endpoint shows, by its public
  # name. Each endpoint picks its own keys with #api_attributes, so one
  # attribute reads the same everywhere it appears.
  API_ATTRIBUTES = {
    pd_id: :pd_id.to_proc,
    public_id: :public_id.to_proc,
    email: :email.to_proc,
    first_name: :first_name.to_proc,
    last_name: :last_name.to_proc,
    full_name: :full_name.to_proc,
    username: :username.to_proc,
    status: :status.to_proc,
    access_level: :access_level.to_proc,
    admin: :admin?.to_proc,
    superadmin: :superadmin?.to_proc,
    owner: :owner?.to_proc,
    staff: :staff?.to_proc,
    pd_dev: :pd_dev?.to_proc,
    email_verified: :email_verified?.to_proc,
    has_password: :has_password?.to_proc,
    locked_at: :locked_at.to_proc,
    created_at: ->(user) { user.created_at.iso8601 },
    updated_at: ->(user) { user.updated_at.iso8601 }
  }.freeze

  has_paper_trail
  # Optional: an account without a password signs in with magic links.
  has_secure_password validations: false

  has_many :visits, class_name: "Ahoy::Visit", dependent: :destroy
  has_many :user_sessions, class_name: "User::Session", dependent: :destroy
  has_many :user_api_keys, dependent: :destroy
  has_many :scam_classifications, class_name: "Scam::Classification", dependent: :destroy
  has_many :service_roles, class_name: "UserServiceRole", dependent: :destroy
  has_many :mcp_feedbacks, dependent: :destroy
  has_one_attached :profile_photo

  enum :access_level, AccessLevel::NAMES.index_by(&:itself), scopes: false, default: :user

  before_validation :generate_pd_id, on: :create
  before_create :set_username
  after_update :notify_role_changes, if: :saved_change_to_access_level?
  after_create_commit :post_signup_tasks

  scope :unverified, -> { where(email_verified: false) }
  scope :last_seen_within, ->(ago) { joins(:user_sessions).where(user_sessions: { last_seen_at: ago.. }).distinct }
  scope :currently_online, -> { last_seen_within(15.minutes.ago) }

  validates :first_name, presence: true
  validates :last_name, presence: true
  validates :email, presence: true, uniqueness: { case_sensitive: false, conditions: -> { kept } }
  validates_email_format_of :email
  validates :email, 'valid_email_2/email': {
    disposable: true,
    message: "Sorry, but we do not accept disposable email providers."
  }
  normalizes :email, with: ->(email) { email.strip.downcase }

  validates :pd_id, presence: true, uniqueness: true, format: {
    with: PD_ID_FORMAT,
    message: "must be in the format PDU{digit}{7 alphanumeric characters}"
  }

  validates :password, length: { minimum: 8 },
                       format: {
                         with: /\A(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()\-_=+\[\]{}|;:'",.<>?\/`~]).+\z/,
                         message: "must include uppercase, lowercase, number, and special character"
                       },
                       if: -> { password.present? }
  validates :password, confirmation: true

  validates :profile_photo,
            content_type: { in: %w[image/jpeg image/png image/webp], message: "must be a JPEG, PNG, or WebP image" },
            size: { less_than: 5.megabytes, message: "must be less than 5MB" },
            if: -> { profile_photo.attached? }

  aasm column: :status do
    state :active, initial: true
    state :suspended
    state :deactivated

    event :suspend do
      transitions from: :active, to: :suspended
    end

    event :reactivate do
      transitions from: %i[suspended deactivated], to: :active
    end

    event :deactivate do
      transitions from: %i[active suspended], to: :deactivated
    end
  end

  # Looks a user up by pd_id (PDU...), public id (usr_...) or UUID. A pd_id
  # matches in any case, because PD_ID_FORMAT allows lowercase letters.
  def self.find_by_any_id!(id)
    id = id.to_s
    return find(id) unless id.upcase.start_with?("PDU")

    find_by(pd_id: id) || where(arel_table[:pd_id].lower.eq(id.downcase)).take!
  end

  def flipper_id
    pd_id
  end

  # The level granted to this user, as stored.
  def granted_level
    AccessLevel[access_level]
  end

  # The level this user acts with: predicates, route constraints, flags and
  # admin pages all read it. A user whose account cannot sign in (suspended,
  # deactivated, locked) acts as a plain user. A suspended user's open session
  # still shows their dashboard, but no longer any admin page. Staff set
  # +pretend_is_not_admin+ from the console to see the app as a plain user.
  def effective_level
    return AccessLevel.lowest if pretend_is_not_admin || !can_authenticate?

    granted_level
  end

  def at_least?(level)
    effective_level.at_least?(level)
  end

  def trusted?
    at_least?(:trusted)
  end

  def admin?
    at_least?(:admin)
  end

  def superadmin?
    at_least?(:superadmin)
  end

  def owner?
    at_least?(:owner)
  end

  def api_attributes(*keys) = keys.index_with { |key| API_ATTRIBUTES.fetch(key).call(self) }

  def make_admin!
    update!(access_level: "admin")
  end

  def remove_privileges!
    update!(access_level: "user")
  end

  # Whether +other+ may change, impersonate or delete this user in the admin
  # area. Judged on the level this user was granted. Nobody manages their own
  # account there: an admin who could would lift their own suspension or level.
  def manageable_by?(other)
    self != other && other.effective_level.manages?(granted_level)
  end

  def viewable_by?(viewer)
    self == viewer || manageable_by?(viewer)
  end

  def can_authenticate?
    active? && !locked?
  end

  def locked?
    locked_at.present?
  end

  def lock!
    update!(locked_at: Time.current)
    user_sessions.destroy_all
  end

  def unlock!
    update!(locked_at: nil)
  end

  def has_password?
    password_digest.present?
  end

  # The attributes that mark the email address verified, or none when it
  # already is, so the first verification time is kept.
  def email_verification_changes
    email_verified? ? {} : { email_verified: true, email_verified_at: Time.current }
  end

  def confirmed?
    confirmed_at.present?
  end

  def confirm_email
    redeem_token(:confirmation, **email_verification_changes)
  end

  # Following the link proves the address, so the first one verifies it.
  def redeem_magic_link
    redeem_token(:magic_link, **email_verification_changes)
  end

  # The password is checked before the token is spent. has_secure_password
  # ignores a blank password, so without the presence check a blank form
  # spent the token and reported success.
  def reset_password(new_password, new_password_confirmation)
    if new_password.blank?
      errors.add(:password, :blank)
      return false
    end

    redeem_token(:password_reset, password: new_password, password_confirmation: new_password_confirmation)
  end

  def full_name
    "#{first_name} #{last_name}"
  end

  def initials
    "#{first_name[0]}#{last_name[0]}".upcase
  end

  def has_profile_photo?
    profile_photo.attached?
  end

  def profile_photo_url(variant: :thumb)
    return nil unless profile_photo.attached?

    size = AVATAR_SIZES[variant]
    size ? profile_photo.variant(resize_to_limit: [ size, size ]) : profile_photo
  end

  # Uses the loaded association when there is one. maximum() always issues a
  # query, so on a list that eager loads sessions this was one SELECT MAX per
  # row despite the includes.
  def last_seen_at
    if user_sessions.loaded?
      user_sessions.filter_map(&:last_seen_at).max
    else
      user_sessions.maximum(:last_seen_at)
    end
  end

  def last_login_at
    user_sessions.maximum(:created_at)
  end

  def touch_api_activity
    touch_throttled(:last_api_activity_at)
  end

  # Per-service roles override the global access level for one service.
  def role_for_service(service)
    service_roles.find_by(service: service)&.role || access_level
  end

  def admin_for_service?(service)
    AccessLevel[role_for_service(service)].at_least?(:admin)
  end

  def assign_service_role!(service, role, granted_by: nil)
    service_role = service_roles.find_or_initialize_by(service: service)
    service_role.grant!(role, by: granted_by)
  end

  private

  def generate_pd_id
    return if pd_id.present?

    self.pd_id = "PDU#{rand(10)}#{SecureRandom.hex(4).upcase[0, 7]}"
  end

  # Takes the shortest free name of the form jmayone, jamayone, jasmayone and
  # so on. When all of them are taken, ops sorts it out by hand.
  def set_username
    return if username.present?

    (1..first_name.length).each do |i|
      candidate = "#{first_name[0, i].downcase}#{last_name.downcase}".gsub(/[^a-z0-9]/, "")
      unless User.exists?(username: candidate)
        self.username = candidate
        return
      end
    end

    full_username = "#{first_name.downcase}#{last_name.downcase}".gsub(/[^a-z0-9]/, "")
    errors.add(:base, "Username conflict - our team will reach out within 24 hours.")
    OpsMailer.with(email: email, desired_username: full_username).username_conflict.deliver_later
    throw(:abort)
  end

  def notify_role_changes
    old_level, new_level = saved_change_to_access_level
    WebhookService.notify_user_role_changed(pd_id, new_level, old_level)
  end

  def post_signup_tasks
    UserMailer.with(user: self).welcome.deliver_later
    OpsMailer.with(user: self).new_user_notification.deliver_later
  end
end
