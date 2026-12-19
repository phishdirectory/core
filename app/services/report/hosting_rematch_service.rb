# frozen_string_literal: true

module Report
  # Looks up who hosts an open case's site again, and reports to any contact
  # the case has not reported to yet.
  #
  # Cases opened before the lookup could name the platform behind a tenant
  # host such as "x.vercel.app" went out without the platform. This gives
  # them the submission they missed.
  class HostingRematchService
    include Report::Logging

    attr_reader :logger

    def initialize(logger: Rails.logger)
      @logger = logger
    end

    # Yields each open case whose site is a tenant of a hosting platform.
    def self.each_platform_tenant_case
      return enum_for(:each_platform_tenant_case) unless block_given?

      Report::Case.unresolved.includes(:reportable).find_each do |report_case|
        host = lookup_target(report_case)
        next if host.blank?

        yield report_case if Report::DomainLookup.platform_tenant?(Report::DomainLookup.normalize_domain(host))
      end
    end

    # The host whose zone decides who serves the site: a shortened link's
    # destination, as in Report::CaseCreationService.
    def self.lookup_target(report_case)
      reportable = report_case.reportable
      return nil unless reportable
      return reportable.destination_domain if reportable.try(:shortened?)

      reportable.domain
    end

    # Spreads the sends to each contact over time, so one run does not mail
    # a platform's abuse desk thousands of reports in an hour. Each contact
    # gets at most per_hour sends in any hour, counted from the run's start.
    class Pacer
      def initialize(per_hour:)
        raise ArgumentError, "per_hour must be positive" unless per_hour.to_i.positive?

        @per_hour = per_hour.to_i
        @counts = Hash.new(0)
      end

      # How long to wait before the next send to this contact.
      def wait_for(contact)
        slot = @counts[contact.id]
        @counts[contact.id] += 1
        (slot * 3600.0 / @per_hour).seconds
      end

      # How long the last send waits, across all contacts.
      def span
        ((@counts.values.max || 0) - 1).clamp(0..) * 3600.0 / @per_hour
      end
    end

    # The submissions added, each queued to send. A case that never started
    # (it had no contacts and went to manual review) is started here, so that
    # Report::ProcessCaseJob, which sends every ready submission at once,
    # never runs for it. With a pacer, each send waits its turn for its
    # contact.
    def rematch!(report_case, pacer: nil)
      return [] unless still_reportable?(report_case)

      host = self.class.lookup_target(report_case)
      return [] if host.blank?

      lookup = Report::DomainLookupService.new(logger: logger).lookup(host)
      return [] unless lookup

      added = report_case.with_lock do
        had_none = report_case.submissions.none?
        submissions = add_missing_submissions(report_case, lookup)
        # A pending case with submissions already has a ProcessCaseJob on the
        # way, which sends ours too. Starting it here would make that job skip
        # the older ones.
        report_case.start_submitting! if had_none && submissions.any? && report_case.may_start_submitting?
        submissions
      end

      # If this run dies before the sends below are queued, the submissions
      # stay unsent: a re-run adds nothing. The rake task logs such a case as
      # FAILED, for a person to send by hand.

      added.each do |submission|
        wait = pacer ? pacer.wait_for(submission.abuse_contact) : 0.seconds
        Report::SubmitReportJob.set(wait: wait).perform_later(submission.id)
      end

      added
    end

    private

    # The gates of Report::CaseCreationService: reporting is on and the site
    # is still judged phishing, with enough confidence. A site that was
    # cleared, protected or discarded since is left alone.
    def still_reportable?(report_case)
      return false unless Flipper.enabled?(:auto_reporting)
      return false unless report_case.public_page_visible?

      verdict = report_case.reportable.verdict
      verdict&.classification == "phishing" &&
        verdict.confidence_score.to_f >= Report::CaseCreationService.confidence_threshold
    end

    def add_missing_submissions(report_case, lookup)
      had_none = report_case.submissions.none?
      report_case.update!(domain_info: lookup.to_summary) if report_case.domain_info.blank?

      added = lookup.matched_contacts.reject { |contact| report_case.submissions.exists?(abuse_contact: contact) }
                    .map { |contact| report_case.add_submission!(contact) }

      # The case went to manual review only because it had no contacts.
      report_case.update!(requires_manual_review: false) if had_none && added.any?

      added.each { |submission| log_info("Added #{submission.abuse_contact.name} to case #{report_case.case_number}") }
      added
    end
  end
end
