# frozen_string_literal: true

module Xarf
  # Writes every X-ARF document phish.directory sends or shows.
  #
  # The standard output follows schema 3 of https://github.com/abusix/xarf,
  # which is the newest published schema. It is PascalCase and nests everything
  # under ReporterInfo and Report. Abuse desks with automated tooling validate
  # against it, so the same document serves the admin UI and the wire.
  #
  # CleanDNS takes an older dialect on its trusted reporter API; see
  # #generate_cleandns_for_submission.
  class ReportGenerator
    SCHEMA_VERSION = "3"

    # Pretty JSON for a domain or URL record, or nil when it is not reportable.
    def self.json_for(record)
      report = new.generate_for_record(record)
      JSON.pretty_generate(report) unless report[:error]
    end

    # @param record [Phish::Domain, Phish::Url]
    # @return [Hash] X-ARF schema 3 report, or { error: } when the record's
    #   classification is never reported
    def generate_for_record(record)
      raise ArgumentError, "Record required" if record.nil?

      payload = Report::Payload.for_record(record)
      mapping = CategoryMapper.to_xarf(payload.classification)
      return { error: "#{record.model_name.human} classification not reportable via XARF" } unless mapping

      build_report(payload, mapping)
    end

    # The document that goes out as an abuse report's xarf.json.
    #
    # A submission carries case context a bare record does not have: the case
    # number, the address replies thread back to, and the addresses the
    # domain resolved to when the case was opened.
    #
    # @return [Hash] X-ARF schema 3 report
    def generate_for_submission(submission)
      raise ArgumentError, "Submission required" if submission.nil?

      payload = submission.report_payload

      build_report(
        payload,
        submission_mapping(payload),
        source_ip: case_source_ip(submission.case),
        contact_email: submission.case.email_address,
        case_url: submission.case.public_url
      )
    end

    # The report for CleanDNS's trusted reporter API (https://docs.cleandns.dev/).
    # It is the version 2 dialect: a ThreatActor, a short ReporterInfo, no
    # severity, and a date without a zone.
    def generate_cleandns_for_submission(submission)
      payload = submission.report_payload
      mapping = submission_mapping(payload)

      {
        "Disclosure" => true,
        "Version" => 2,
        "ReporterInfo" => {
          "ReporterOrg" => Report::Identity::ORG,
          "ReporterOrgDomain" => Report::Identity::ORG,
          "ReporterContactName" => Report::Identity::CONTACT_NAME,
          "ReporterContactEmail" => Report::Identity::REPORTS_EMAIL
        },
        "Report" => {
          "ReportClass" => mapping[:report_class],
          "ReportType" => mapping[:report_type],
          "ReporterNotes" => notes(payload, submission.case.email_address, submission.case.public_url),
          "Ongoing" => true,
          "Date" => parse_time(payload.detected_at).strftime("%Y-%m-%d %H:%M:%S"),
          "ThreatActor" => payload.domain,
          "SourceUrl" => payload.target_url,
          "Custom" => custom_fields(payload, submission.case.public_url)
        }
      }
    end

    private

    # case_url is read when the report is built, not from the stored payload,
    # so a replaced link is never sent.
    def build_report(payload, mapping, source_ip: nil, contact_email: nil, case_url: nil)
      {
        "Version" => SCHEMA_VERSION,
        "ReporterInfo" => reporter_info(contact_email),
        "Disclosure" => true,
        "Report" => {
          "ReportClass" => mapping[:report_class],
          "ReportType" => mapping[:report_type],
          "Date" => parse_time(payload.detected_at).iso8601,
          "SourceUrl" => payload.target_url,
          "SourceIp" => Report::Network.ip(source_ip)&.to_s,
          "Ongoing" => true,
          "ReporterCaseID" => payload.case_reference,
          "ReporterSeverity" => CategoryMapper.severity_for_confidence(payload.confidence),
          "ReporterNotes" => notes(payload, contact_email, case_url),
          "Custom" => custom_fields(payload, case_url)
        }.compact
      }
    end

    # ReporterInfo forbids properties outside this set, so nothing else goes in.
    def reporter_info(contact_email)
      {
        "ReporterType" => "Org",
        "ReporterOrg" => Report::Identity::ORG,
        "ReporterOrgDomain" => Report::Identity::ORG,
        "ReporterOrgEmail" => Report::Identity::REPORTS_EMAIL,
        "ReporterContactName" => Report::Identity::CONTACT_NAME,
        "ReporterContactEmail" => contact_email || Report::Identity::REPORTS_EMAIL
      }
    end

    # A case is only opened for phishing, so a submission always has a type.
    def submission_mapping(payload)
      CategoryMapper.to_xarf(payload.classification) || CategoryMapper.to_xarf("phishing")
    end

    # SourceIp only accepts an IP literal. Prefer IPv4: a report is more useful
    # to a host when it names the address most of the traffic reached.
    def case_source_ip(report_case)
      info = report_case.domain_info || {}

      Array(info["a_records"]).first || Array(info["aaaa_records"]).first
    end

    def parse_time(timestamp)
      Time.parse(timestamp.to_s).utc
    rescue ArgumentError, TypeError
      Time.current.utc
    end

    def notes(payload, contact_email, case_url = nil)
      notes = "Phishing site detected by #{Report::Identity::ORG} with " \
              "#{payload.confidence_percent}% confidence. " \
              "Detection sources: #{payload.sources_text}."
      notes += " Case reference: #{payload.case_reference}." if payload.case_reference.present?
      notes += " Evidence: #{case_url}" if case_url.present?
      notes += " Reply to #{contact_email} with any update on your investigation." if contact_email.present?
      notes
    end

    # Custom only accepts string and integer values.
    def custom_fields(payload, case_url = nil)
      {
        "CaseReference" => payload.case_reference,
        "CaseUrl" => case_url,
        "Confidence" => payload.confidence_percent,
        "DetectionSources" => payload.sources_text
      }.compact
    end
  end
end
