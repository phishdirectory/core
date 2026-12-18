# frozen_string_literal: true

# The one-way digest stored in place of a secret: API keys, service keys and
# emailed tokens. The secrets are long and random, so a plain SHA-256 is enough
# and lets a lookup find the row by its digest.
module SecretDigest
  def self.call(secret)
    Digest::SHA256.hexdigest(secret.to_s)
  end
end
