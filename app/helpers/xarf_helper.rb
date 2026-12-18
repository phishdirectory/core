# frozen_string_literal: true

# How the public X-ARF page presents an outcome that has no report.
#
# The tone and heading belong next to Xarf::PublicReportService::MESSAGES;
# they live here until that service can take them.
module XarfHelper
  Outcome = Data.define(:tone, :heading)

  OUTCOMES = {
    lookup_failed: Outcome.new(tone: :warning, heading: "The check could not be completed"),
    clean: Outcome.new(tone: :success, heading: "This looks legitimate"),
    protected: Outcome.new(tone: :success, heading: "This looks legitimate"),
    unknown: Outcome.new(tone: :info, heading: "Nothing on this yet")
  }.freeze

  DEFAULT_OUTCOME = Outcome.new(tone: :warning, heading: "We cannot check that")

  PANEL_CLASSES = {
    warning: "bg-agent-yellow text-ink-solid border-line",
    success: "bg-card border-line",
    info: "bg-card border-line"
  }.freeze

  def xarf_outcome(result)
    OUTCOMES.fetch(result.status, DEFAULT_OUTCOME)
  end

  def xarf_outcome_panel_class(result)
    PANEL_CLASSES.fetch(xarf_outcome(result).tone)
  end
end
