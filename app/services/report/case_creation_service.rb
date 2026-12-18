# frozen_string_literal: true

module Report
  # Opens a report case for a phishing domain or URL whose verdict is above
  # the configured confidence threshold, with one submission per abuse
  # contact that should hear about it.
  class CaseCreationService
    include Report::Logging

    DEFAULT_CONFIDENCE_THRESHOLD = Verdict::HIGH_CONFIDENCE

    attr_reader :reportable, :verdict, :logger

    def initialize(reportable, verdict, logger: Rails.logger)
      @reportable = reportable
      @verdict = verdict
      @logger = logger
    end

    # nil when #decline_reason says no.
    def create_case!
      return nil if decline_reason

      lookup = lookup_domain

      Report::Case.transaction do
        report_case = Report::Case.create!(
          reportable: reportable,
          verdict_snapshot: create_verdict_snapshot,
          confidence_at_creation: verdict.confidence_score,
          domain_info: lookup&.to_summary || {}
        )
        log_info("Created case #{report_case.case_number} for #{reportable.domain}")

        create_submissions(report_case, contacts_for(lookup))

        if report_case.submissions.empty?
          report_case.mark_for_manual_review!("No abuse contacts found")
          Report::GeneratePdfJob.perform_later(report_case.id)
        else
          Report::ProcessCaseJob.perform_later(report_case.id)
        end

        report_case
      end
    end

    # Why create_case! would decline, or nil when it would go ahead.
    #
    # The background jobs only ever needed a yes or a no. The public XARF tool
    # has to tell the person in front of it why nothing happened, and
    # "create_case! returned nil" is not something anyone can act on.
    #
    # One of :not_phishing, :low_confidence, :reporting_disabled or
    # :existing_case. It is worked out once, so the reason a caller reads after
    # create_case! is the one create_case! acted on.
    def decline_reason
      return @decline_reason if defined?(@decline_reason)

      @decline_reason =
        if verdict&.classification != "phishing" then :not_phishing
        elsif verdict.confidence_score.to_f < confidence_threshold then :low_confidence
        elsif !Flipper.enabled?(:auto_reporting) then :reporting_disabled
        elsif existing_case then :existing_case
        end
    end

    # The open case already covering this domain or URL, if there is one.
    def existing_case
      Report::Case.unresolved.find_by(reportable: reportable)
    end

    private

    def confidence_threshold
      Rails.application.credentials.dig(:reporting, :confidence_threshold) || DEFAULT_CONFIDENCE_THRESHOLD
    end

    # The case keeps the verdict as it stood when the report went out.
    def create_verdict_snapshot
      Verdict.create!(
        classification: verdict.classification,
        confidence_score: verdict.confidence_score,
        sources: verdict.sources,
        metadata: (verdict.metadata || {}).merge(
          snapshot_of: verdict.id,
          snapshot_at: Time.current.iso8601
        )
      )
    end

    # A failed registration or DNS lookup must not stop the case: with no
    # contacts it goes to manual review instead.
    def lookup_domain
      domain = lookup_target
      return nil if domain.blank?

      Report::DomainLookupService.new(logger: logger).lookup(domain)
    rescue StandardError => e
      log_error("Failed to fetch domain info", e)
      nil
    end

    # A shortened link is hosted by whoever runs its destination, not by the
    # shortener, so the registration and the zone that matter are the
    # destination's. A link that never expanded has none to look up.
    def lookup_target
      return reportable.domain unless shortened?

      reportable.destination_domain
    end

    def shortened? = reportable.try(:shortened?)

    def contacts_for(lookup)
      (Array(lookup&.matched_contacts) + shortener_contacts + Report::AbuseContact.always_report_to.to_a).uniq
    end

    # The shortener can disable the link itself. Its contact names the
    # shortener's host in hostname_patterns.
    def shortener_contacts
      return [] unless shortened?

      Array(Report::AbuseContact.find_for_hostnames([ reportable.domain ]))
    end

    # A shortened link has two sites in it. The shortener hears about its own
    # link and where it leads. Everyone else hears about the destination, which
    # is the site they run, and the link that led there.
    def shortened_link_facts(to_shortener)
      destination = reportable.try(:expanded_url)
      return {} if !shortened? || destination.blank?
      return { destination_url: destination } if to_shortener

      { domain: reportable.destination_domain, url: destination, shortened_url: reportable.url }
    end

    # Hosting provider submissions wait for the registrar's to go out first.
    def create_submissions(report_case, contacts)
      registrar_submission = nil
      shorteners = shortener_contacts

      contacts.sort_by(&:priority).each do |contact|
        depends_on = registrar_submission if contact.contact_type_hosting?
        submission = report_case.add_submission!(contact, depends_on: depends_on,
                                                 **shortened_link_facts(shorteners.include?(contact)))
        registrar_submission = submission if contact.contact_type_registrar?
      end
    end
  end
end
