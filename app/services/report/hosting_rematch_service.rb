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

    # The submissions added, each one queued to send.
    def rematch!(report_case)
      host = self.class.lookup_target(report_case)
      return [] if host.blank?

      lookup = Report::DomainLookupService.new(logger: logger).lookup(host)
      return [] unless lookup

      report_case.update!(domain_info: lookup.to_summary) if report_case.domain_info.blank?

      added = lookup.matched_contacts.reject { |contact| report_case.submissions.exists?(abuse_contact: contact) }
      added.map do |contact|
        submission = report_case.add_submission!(contact)
        Report::SubmitReportJob.perform_later(submission.id)
        log_info("Added #{contact.name} to case #{report_case.case_number}")
        submission
      end
    end
  end
end
