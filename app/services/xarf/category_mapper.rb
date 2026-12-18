# frozen_string_literal: true

module Xarf
  # Maps phish.directory classifications onto the X-ARF schema 3 taxonomy
  # published at https://github.com/abusix/xarf.
  #
  # Schema 3 splits a report into a ReportClass and a ReportType. Phishing is a
  # Content report; the other classes (Activity, Vulnerability) describe abuse
  # this directory does not classify.
  class CategoryMapper
    # Schema 3 has no type for an unconfirmed site, so "suspicious" is reported
    # as Phishing too. ReporterSeverity and the notes carry the confidence, so
    # the receiving desk still sees that the finding is not confirmed. Clean,
    # unknown and protected domains are never reported.
    CLASSIFICATION_TO_XARF = {
      "phishing" => { report_class: "Content", report_type: "Phishing" },
      "suspicious" => { report_class: "Content", report_type: "Phishing" }
    }.freeze

    # ReporterSeverity is a closed low/medium/high enum. Its bands are
    # stricter than Verdict::HIGH_CONFIDENCE: every reported verdict is
    # already high confidence, and "high" severity asks a desk to act first.
    HIGH_SEVERITY_CONFIDENCE = 0.9
    MEDIUM_SEVERITY_CONFIDENCE = 0.7

    class << self
      # nil when the classification is never reported.
      def to_xarf(classification)
        CLASSIFICATION_TO_XARF[classification.to_s]
      end

      def severity_for_confidence(confidence)
        case confidence.to_f
        when HIGH_SEVERITY_CONFIDENCE.. then "high"
        when MEDIUM_SEVERITY_CONFIDENCE...HIGH_SEVERITY_CONFIDENCE then "medium"
        else "low"
        end
      end
    end
  end
end
