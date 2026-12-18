# frozen_string_literal: true

class UserApiKey < ApplicationRecord
  include SoftDeletable
  include EncodedIds::UuidIdentifiable
  include DigestedKey
  include ThrottledTouch

  set_public_id_prefix "uak"

  # The prefix is how the API tells a user key from a service key.
  KEY_PREFIX = "pdat_"
  PLAINTEXT_PATTERN = /#{KEY_PREFIX}[A-Za-z0-9_-]{43}/

  belongs_to :user
  has_many :api_requests, as: :authenticatable, dependent: :destroy

  before_validation :generate_key, on: :create

  validates :name, presence: true

  scope :active, -> { where(active: true) }

  def self.key?(plaintext)
    plaintext.to_s.start_with?(KEY_PREFIX)
  end

  def self.authenticate(plaintext)
    super&.tap(&:touch_last_used)
  end

  def expired?
    expires_at.present? && expires_at <= Time.current
  end

  # A key acts as its user, so it stops working while the user cannot sign in.
  def usable?
    active? && !expired? && user&.can_authenticate?
  end

  def touch_last_used
    touch_throttled(:last_used_at)
  end

  def revoke!
    update!(active: false)
  end

  def reactivate!
    update!(active: true)
  end

  private

  def generate_key
    assign_new_key("#{KEY_PREFIX}#{SecureRandom.urlsafe_base64(32)}")
  end
end
