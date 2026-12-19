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

    # The submissions added. A case that never started (it had no contacts
    # and went to manual review) is started through Report::ProcessCaseJob,
    # which queues its sends. That also happens when nothing new was added,
    # so a run that failed to queue the job is repaired by the next one.
    # Otherwise each new submission is queued here.
    def rematch!(report_case)
      return [] unless still_reportable?(report_case)

      host = self.class.lookup_target(report_case)
      return [] if host.blank?

      lookup = Report::DomainLookupService.new(logger: logger).lookup(host)
      return [] unless lookup

      added = report_case.with_lock { add_missing_submissions(report_case, lookup) }

      if report_case.pending?
        Report::ProcessCaseJob.perform_later(report_case.id) if report_case.submissions.any?
      else
        added.each { |submission| Report::SubmitReportJob.perform_later(submission.id) }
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
