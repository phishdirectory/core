# frozen_string_literal: true

# Where an API request carries its key, and which kind of key it is. Used by
# the API controllers to authenticate and by Rack::Attack to bucket requests,
# so both read the same key from the same places.
module ApiCredential
  AUTHORIZATION = /\A(?:Bearer|Token)\s+(?:token=)?"?([^",\s]+)"?/i

  module_function

  # The plaintext key from the Authorization header (Bearer or Token), the
  # X-API-Key header or the api_key query parameter, in that order.
  # Works on an ActionDispatch::Request and on a plain Rack::Request.
  def from(request)
    request.get_header("HTTP_AUTHORIZATION").to_s[AUTHORIZATION, 1].presence ||
      request.get_header("HTTP_X_API_KEY").presence ||
      request.params["api_key"].presence
  end

  # The usable UserApiKey or Service::Key for a plaintext key, or nil.
  def authenticate(plaintext)
    return nil if plaintext.blank?

    if UserApiKey.key?(plaintext)
      UserApiKey.authenticate(plaintext)
    else
      Service::Key.authenticate(plaintext)
    end
  end
end
