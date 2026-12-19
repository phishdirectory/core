# frozen_string_literal: true

# The evidence page for a report case, open without an account. We send its
# link to registrars, hosts and vendors with every report, so they can see why
# we flagged a site. The token in the path is the only credential, so the page
# shows evidence only. It never shows abuse contact addresses, submission
# errors, payloads or vendor responses, the case's emails, or its notes.
class PublicCasesController < ApplicationController
  # Read from domain_info by name, so a key added to it later stays private
  # until someone adds it here. The abuse addresses in it are never shown.
  INFRASTRUCTURE_FIELDS = {
    "registrar_name" => "Registrar",
    "hosting_provider" => "Hosting provider",
    "nameservers" => "Nameservers",
    "a_records" => "IPv4 addresses",
    "aaaa_records" => "IPv6 addresses",
    "domain_created_at" => "Domain registered"
  }.freeze

  # Trusted sources are stored as "service:<name>". Which partners feed us is
  # not public.
  TRUSTED_SOURCE_PREFIX = "service:"
  TRUSTED_SOURCE_LABEL = "Trusted partner feed"

  # What a reviewer may see of a submission's state. A failed or skipped
  # submission is internal and is not shown.
  PUBLIC_SUBMISSION_STATUSES = {
    "pending" => "pending",
    "queued" => "pending",
    "sent" => "sent",
    "acknowledged" => "acknowledged",
    "resolved" => "resolved"
  }.freeze

  Source = Data.define(:name, :verdict, :confidence, :url, :exact)
  Submission = Data.define(:contact, :contact_type, :status, :updated_at)

  # Ahoy stores a new visit's landing page, and a browser sends the page URL
  # as the Referer, so neither may see the token. No cache may keep the page
  # either, so a replaced link stops working everywhere at once.
  skip_before_action :track_ahoy_visit
  before_action do
    response.set_header("X-Robots-Tag", "noindex, nofollow")
    response.set_header("Referrer-Policy", "no-referrer")
    response.set_header("Cache-Control", "no-store")
  end

  def show
    @report_case = Report::Case.find_by_public_token(params[:token])
    return render(:not_found, status: :not_found) unless @report_case&.public_page_visible?

    @verdict = @report_case.verdict_snapshot
    @scam_type = scam_type
    @sources = sources
    @infrastructure = infrastructure
    @submissions = submissions
    @disputed_at = @report_case.disputes.under_review.minimum(:created_at)
  end

  private

  def scam_type
    category = @report_case.scam_category
    taxonomy = Scam::TAXONOMY[category]
    return unless taxonomy

    subcategory = @report_case.scam_subcategory
    subcategory = nil unless taxonomy[:subcategories].key?(subcategory)

    {
      name: [ taxonomy[:name], subcategory&.titleize ].compact.join(" / "),
      description: subcategory ? taxonomy[:subcategories][subcategory] : taxonomy[:description]
    }
  end

  def sources
    entries = @verdict&.source_entries || []

    entries.filter_map { |entry|
      next if entry.service.blank?

      trusted = entry.service.to_s.start_with?(TRUSTED_SOURCE_PREFIX)
      Source.new(
        name: trusted ? TRUSTED_SOURCE_LABEL : entry.service.to_s.titleize,
        verdict: entry.verdict&.to_s,
        confidence: entry.confidence.is_a?(Numeric) ? entry.confidence : nil,
        url: trusted ? nil : helpers.safe_external_url(entry.url),
        exact: entry.link_kind == "exact"
      )
    }.sort_by { |source| -(source.confidence || 0) }
  end

  def infrastructure
    info = @report_case.domain_info || {}

    INFRASTRUCTURE_FIELDS.filter_map do |key, label|
      values = Array(info[key]).map(&:to_s).compact_blank
      [ label, values ] if values.any?
    end
  end

  # Who we reported to and how far each report got, without what was sent
  # or what came back.
  def submissions
    @report_case.submissions.includes(:abuse_contact).order(:created_at).filter_map do |submission|
      status = PUBLIC_SUBMISSION_STATUSES[submission.status]
      next unless status

      Submission.new(
        contact: submission.abuse_contact&.name,
        contact_type: submission.abuse_contact&.contact_type,
        status: status,
        updated_at: submission.resolved_at || submission.acknowledged_at || submission.sent_at
      )
    end
  end
end
