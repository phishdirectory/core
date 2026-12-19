# frozen_string_literal: true

# Writes one ApiRequest row for each request of a known caller. The JSON API
# (Api::V1::BaseController) and the MCP endpoint (McpController) use it.
#
# The including controller defines loggable_authenticatable: the key or
# application that made the request. When it is nil, no row is written, so a
# request refused before the caller is known leaves no row. The controller
# sets @current_user when a person made the request.
#
# api_request_extra_attributes returns more columns for the row. The default
# adds none. touch_api_activity? says if the request moves the person's
# last_api_activity_at. The default is every logged request.
module ApiRequestLogging
  extend ActiveSupport::Concern

  included do
    around_action :log_api_request
  end

  protected

  # The rescue below must stay inside write_api_request_log. If it also
  # covered the yield, every exception an action raises would be swallowed
  # here, the client would get an empty 200, and the rescue_from handlers
  # of the controller would never run.
  def log_api_request
    start_time = Time.current

    begin
      yield
    rescue StandardError
      write_api_request_log(start_time, response_code: 500)
      raise
    end

    write_api_request_log(start_time)
  end

  def write_api_request_log(start_time, response_code: nil)
    return unless loggable_authenticatable

    duration_ms = ((Time.current - start_time) * 1000).round
    status = response_code || response.status

    @current_user&.touch_api_activity if touch_api_activity?(status)

    ApiRequest.create!(
      authenticatable: loggable_authenticatable,
      user: @current_user,
      request_path: request.path,
      request_method: request.method,
      ip_address: request.remote_ip,
      user_agent: request.user_agent,
      request_headers: filtered_request_headers.to_json,
      request_body: loggable_body(status) { truncated_request_body },
      response_code: status,
      response_body: loggable_body(status) { truncated_response_body },
      duration_ms: duration_ms,
      requested_at: start_time,
      **api_request_extra_attributes
    )
  rescue StandardError => e
    Rails.logger.error("[ApiRequestLog] Failed to log request: #{e.message}")
  end

  # More columns for the row. A controller overrides it.
  def api_request_extra_attributes
    {}
  end

  # A controller overrides it.
  def touch_api_activity?(_status)
    true
  end

  # Bodies are only worth keeping when something went wrong. Storing up to
  # 20KB of body on every successful call was the largest contributor to
  # the size of this table, and the rows were never read.
  def loggable_body(status)
    return nil if status.to_i < 400

    redact_sensitive_values(yield)
  end

  # config.filter_parameters governs the Rails logger, not this manual
  # write, so bodies reached the database unfiltered. That put plaintext
  # passwords from /identity/authenticate and freshly minted webhook
  # secrets into api_requests, where the admin UI rendered them verbatim.
  def redact_sensitive_values(body)
    return nil if body.blank?

    parsed = JSON.parse(body)
    parameter_filter.filter(parsed).to_json
  rescue JSON::ParserError
    # Not JSON, so we cannot tell a secret from any other substring.
    # Dropping it is the only safe option.
    "[unparseable body omitted]"
  end

  def parameter_filter
    @parameter_filter ||= ActiveSupport::ParameterFilter.new(
      Rails.application.config.filter_parameters
    )
  end

  private

  def filtered_request_headers
    sensitive_headers = %w[authorization x-api-key cookie set-cookie]
    headers_hash = {}

    request.headers.each do |key, value|
      next unless key.start_with?("HTTP_") || %w[CONTENT_TYPE CONTENT_LENGTH].include?(key)

      header_name = key.sub(/^HTTP_/, "").tr("_", "-").downcase
      next if sensitive_headers.include?(header_name)

      headers_hash[header_name] = value
    end

    headers_hash
  end

  def truncated_request_body
    return nil if request.body.blank?

    # Rewind first. Parameter parsing has usually already read the stream
    # to EOF, so reading without rewinding returned an empty string and the
    # body was silently never captured.
    request.body.rewind
    body = request.body.read
    request.body.rewind
    body&.truncate(10_000)
  rescue IOError, SystemCallError
    nil
  end

  def truncated_response_body
    response.body.to_s.truncate(10_000)
  end
end
