# frozen_string_literal: true

module IokHelper
  SEVERITY_TONES = {
    Iok::Severity::MALICIOUS => :danger,
    Iok::Severity::SUSPICIOUS => :warning,
    Iok::Severity::INFORMATIONAL => :neutral
  }.freeze

  def iok_severity_badge(severity)
    render "shared/badge", label: severity, tone: SEVERITY_TONES.fetch(severity, :neutral)
  end

  def iok_enabled_badge(indicator)
    render "shared/badge", label: indicator.enabled? ? "Enabled" : "Disabled", tone: indicator.enabled? ? :success : :neutral
  end
end
