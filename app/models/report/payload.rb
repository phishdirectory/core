# frozen_string_literal: true

module Report
  # What a report says about one phishing site.
  #
  # Every channel (email, X-ARF, vendor APIs, web forms) words the report its
  # own way, but they all read it from here. A submission stores the hash as
  # the record of what was sent, so old submissions keep the facts they went
  # out with.
  class Payload
    DEFAULT_SOURCES = "phish.directory aggregated threat intelligence"
    RISK_VERDICTS = %w[phishing suspicious].freeze

    # A report about a domain or URL record that has no case yet.
    def self.for_record(record)
      verdict = record.verdict

      new(
        domain: record.domain,
        url: record.is_a?(Phish::Url) ? record.url : nil,
        classification: verdict&.classification,
        confidence: verdict&.confidence_score,
        sources: verdict&.sources_list,
        detected_at: verdict&.created_at&.iso8601
      )
    end

    def initialize(attributes = {})
      @attributes = attributes.to_h.with_indifferent_access
    end

    def [](key) = @attributes[key]
    def to_h = @attributes.to_h

    def domain = self[:domain]
    def url = self[:url]
    def classification = self[:classification]
    def confidence = self[:confidence]
    def sources = Array(self[:sources])
    def detected_at = self[:detected_at]
    def case_reference = self[:case_reference]
    def case_url = self[:case_url]
    def reporter_email = self[:reporter_email]

    # The address to report: the URL when the case is about one, otherwise
    # the domain's root.
    def target_url
      url.presence || "https://#{domain}"
    end

    def confidence_percent
      (confidence.to_f * 100).round
    end

    # Payloads stored before sources had one shape name a source "name"
    # rather than "service".
    def source_names
      sources.filter_map do |source|
        name = source.is_a?(Hash) ? source.with_indifferent_access.values_at(:service, :name).compact.first : source.to_s.presence
        Phish::ServiceFactory.display_name(name) if name.present?
      end.uniq
    end

    # The sources that called the site phishing or suspicious. A source
    # stored without its own verdict counts, because it was only stored
    # for what it found.
    def flagging_source_names
      flagging = sources.select do |source|
        next true unless source.is_a?(Hash)

        source = source.with_indifferent_access
        result = source[:result]
        verdict = source[:verdict] || (result.is_a?(Hash) ? result.with_indifferent_access[:verdict] : result)
        verdict.blank? || RISK_VERDICTS.include?(verdict.to_s)
      end
      self.class.new(sources: flagging).source_names
    end

    def sources_text
      source_names.any? ? source_names.join(", ") : DEFAULT_SOURCES
    end
  end
end
