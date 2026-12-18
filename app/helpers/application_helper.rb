# frozen_string_literal: true

module ApplicationHelper
  # Returns nil for anything that is not http or https (javascript:, data:, ...).
  def safe_external_url(url)
    return nil if url.blank?

    uri = URI.parse(url.to_s)
    %w[http https].include?(uri.scheme&.downcase) ? url : nil
  rescue URI::InvalidURIError
    nil
  end

  # Every colour in the UI is a tone. The server renders tones through this map
  # and sends it to the command palette, so there is no second copy in JS.
  # Seamrail has no status colours, so a tone is a ground from its chart and
  # agent series, and the label always says the state in words. Only danger
  # is red: ribbon, the one red that carries white text at 12px.
  TONE_CLASSES = {
    success: "bg-bar-4 text-ink",
    warning: "bg-agent-yellow text-ink-solid",
    danger: "bg-ribbon text-on-brand",
    info: "bg-bar-3 text-ink",
    accent: "bg-bar-2 text-ink",
    neutral: "bg-silver text-ink"
  }.freeze

  # Keys are the AASM states of User (active, suspended, deactivated) and
  # Service (active, suspended, decommissioned).
  ACCOUNT_STATUS_TONES = {
    "active" => :success,
    "suspended" => :warning,
    "deactivated" => :danger,
    "decommissioned" => :danger
  }.freeze

  ACCESS_LEVEL_TONES = {
    "owner" => :accent,
    "superadmin" => :danger,
    "admin" => :warning,
    "trusted" => :info
  }.freeze

  # Keys are WebhookDelivery::STATUSES.
  WEBHOOK_STATUS_TONES = {
    "pending" => :neutral,
    "delivering" => :info,
    "delivered" => :success,
    "failed" => :danger
  }.freeze

  HTTP_METHOD_TONES = {
    "GET" => :info,
    "POST" => :success,
    "PUT" => :warning,
    "PATCH" => :warning,
    "DELETE" => :danger
  }.freeze

  def tone_classes(tone)
    TONE_CLASSES.fetch(tone, TONE_CLASSES[:neutral])
  end

  def account_status_tone(status)
    ACCOUNT_STATUS_TONES.fetch(status.to_s, :neutral)
  end

  def access_level_tone(level)
    ACCESS_LEVEL_TONES.fetch(level.to_s, :neutral)
  end

  def webhook_status_tone(status)
    WEBHOOK_STATUS_TONES.fetch(status, :neutral)
  end

  def webhook_status_badge(status, size: :sm)
    render "shared/badge", label: status.titleize, tone: webhook_status_tone(status), size: size
  end

  def http_method_badge(method, size: :sm)
    render "shared/badge", label: method, tone: HTTP_METHOD_TONES.fetch(method, :neutral), size: size, mono: true
  end

  def http_status_badge(code, size: :sm)
    tone = case code
    when 200..299 then :success
    when 400..499 then :warning
    when 500..599 then :danger
    else :neutral
    end
    render "shared/badge", label: code, tone: tone, size: size, mono: true
  end

  # The request path with the query string overridden by `changes`. Blank
  # values drop out, which is how a filter is cleared.
  def current_path_with(changes)
    query = request.query_parameters.merge(changes.stringify_keys).compact_blank
    [ request.path, query.to_query.presence ].compact.join("?")
  end

  # Renders a partial when the current controller has one, for templates shared
  # by controllers that differ in a few sections.
  def render_optional(partial, **locals)
    render(partial, **locals) if lookup_context.exists?(partial, lookup_context.prefixes, true)
  end
end
