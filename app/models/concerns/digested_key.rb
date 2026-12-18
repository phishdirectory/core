# frozen_string_literal: true

# A credential stored only as a SHA-256 digest in key_digest. The plaintext
# exists on the instance that created it, for the one request that shows it.
#
# The including model defines usable? and calls assign_new_key on create.
module DigestedKey
  extend ActiveSupport::Concern

  def self.digest(plaintext)
    Digest::SHA256.hexdigest(plaintext.to_s)
  end

  included do
    attr_accessor :plaintext_key

    validates :key_digest, presence: true, uniqueness: true
  end

  class_methods do
    def find_by_key(plaintext)
      return nil if plaintext.blank?

      find_by(key_digest: DigestedKey.digest(plaintext))
    end

    def authenticate(plaintext)
      key = find_by_key(plaintext)
      key if key&.usable?
    end
  end

  private

  def assign_new_key(plaintext)
    return if key_digest.present?

    self.plaintext_key = plaintext
    self.key_digest = DigestedKey.digest(plaintext)
  end
end
