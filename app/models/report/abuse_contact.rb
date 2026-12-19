# frozen_string_literal: true

class Report::AbuseContact < ApplicationRecord
  self.table_name = "report_abuse_contacts"

  include SoftDeletable
  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "rac"

  has_paper_trail

  has_encrypted :api_endpoint, :api_key

  # Priority for a new contact of each type. Lower numbers are reported first.
  DEFAULT_PRIORITIES = {
    "registrar" => 10,
    "security_vendor" => 20,
    "hosting" => 30,
    "other" => 50
  }.freeze

  has_many :submissions, class_name: "Report::Submission",
           foreign_key: :abuse_contact_id,
           dependent: :restrict_with_error,
           inverse_of: :abuse_contact

  has_many :matched_as_hosting, class_name: "Report::DomainLookup",
           foreign_key: :matched_hosting_contact_id,
           dependent: :nullify,
           inverse_of: :matched_hosting_contact

  has_many :matched_as_registrar, class_name: "Report::DomainLookup",
           foreign_key: :matched_registrar_contact_id,
           dependent: :nullify,
           inverse_of: :matched_registrar_contact

  enum :contact_type, {
    registrar: "registrar",
    hosting: "hosting",
    security_vendor: "security_vendor",
    other: "other"
  }, prefix: true

  enum :method, {
    email: "email",
    web_form: "web_form",
    api: "api"
  }, prefix: :contact

  validates :name, presence: true
  validates :contact_type, presence: true
  validates :method, presence: true
  validates :email, presence: true, if: -> { contact_email? }
  validates :web_form_url, presence: true, if: -> { contact_web_form? }
  validates :email, format: { with: URI::MailTo::EMAIL_REGEXP }, allow_blank: true
  validates :web_form_url, format: { with: URI::DEFAULT_PARSER.make_regexp(%w[http https]) }, allow_blank: true
  validates :priority, numericality: { only_integer: true, greater_than: 0 }

  scope :active, -> { where(active: true) }
  scope :registrars, -> { where(contact_type: "registrar") }
  scope :trusted, -> { where(trusted_reporter: true) }
  scope :by_priority, -> { order(priority: :asc) }
  scope :with_ip_ranges, -> { where("jsonb_array_length(ip_ranges) > 0") }

  class << self
    def find_for_registrar(registrar_name)
      return nil if registrar_name.blank?

      active.registrars.find do |contact|
        patterns = contact.registrar_patterns || []
        patterns.any? { |p| registrar_name.downcase.include?(p.downcase) }
      end
    end

    # Find contact matching any hostname the domain's zone points at
    #
    # Nameservers, CNAME targets, reverse lookups and MX exchanges all name a
    # provider the same way, so one list of globs per contact matches all of
    # them. A CNAME is often the only record that names the platform serving a
    # phishing page, because its addresses are shared anycast ones.
    #
    # @param hostnames [Array<String>] hostnames from the zone
    # @return [Report::AbuseContact, nil]
    def find_for_hostnames(hostnames, globs: true)
      hostnames = Array(hostnames).compact_blank
      return nil if hostnames.empty?

      active.by_priority.find { |contact| contact.matches_hostname?(hostnames, globs: globs) }
    end

    # Find contact whose published IP ranges cover any of the given addresses
    #
    # Nameserver patterns only identify a host when the site also uses that
    # host's DNS, which phishing sites usually do not. Matching the addresses a
    # domain actually resolves to is what finds the provider serving the page.
    #
    # @param addresses [Array<String>] IP addresses the domain resolves to
    # @return [Report::AbuseContact, nil]
    def find_for_ip(addresses)
      ips = Array(addresses).filter_map { |address| Report::Network.ip(address) }
      return nil if ips.empty?

      active.with_ip_ranges.by_priority.find { |contact| contact.covers_ip?(ips) }
    end

    # Contacts that receive every report, whoever hosts the site
    def always_report_to
      active.trusted.by_priority
    end
  end

  # The handler a submission service uses for this contact: the one named in
  # web_form_fields, or else the first whose name patterns match the contact
  # name. Contacts created by hand rarely set the field, so the name decides.
  #
  # @param handlers [Hash{String => Array<String>}] handler => name patterns
  # @return [String, nil]
  def handler_in(handlers)
    configured = web_form_fields.to_h.values_at("handler", "api_type").compact.first.to_s.downcase
    return configured if handlers.key?(configured)

    handlers.find { |_handler, patterns| patterns.any? { |pattern| name.downcase.include?(pattern) } }&.first
  end

  # Check whether any of the given hostnames matches this contact's patterns
  #
  # A bare pattern also matches its own subdomains, so "digitalocean.com"
  # covers "ns1.digitalocean.com" without every entry needing a glob.
  #
  # A site's own name is chosen by whoever registered it, so for it pass
  # globs: false. Then "*awsdns-*" does not match "awsdns-login.com", and
  # only a pattern and its subdomains match.
  #
  # @param hostnames [Array<String>] hostnames from the zone
  # @param globs [Boolean] whether glob patterns may match
  # @return [Boolean]
  def matches_hostname?(hostnames, globs: true)
    patterns = Report::Network.hostnames(hostname_patterns)
    return false if patterns.empty?

    names = Report::Network.hostnames(hostnames)

    patterns.any? do |pattern|
      names.any? do |name|
        (globs && File.fnmatch?(pattern, name, File::FNM_CASEFOLD)) ||
          name == pattern ||
          name.end_with?(".#{pattern}")
      end
    end
  end

  # Check whether any of the given addresses falls inside this contact's ranges
  #
  # @param addresses [Array<IPAddr>] parsed addresses
  # @return [Boolean]
  def covers_ip?(addresses)
    return false if cidr_ranges.empty?

    Array(addresses).any? do |address|
      cidr_ranges.any? { |range| range.include?(address) }
    end
  end

  def record_submission_sent!
    increment!(:reports_sent)
  end

  def record_acknowledgment!
    increment!(:reports_acknowledged)
    update_response_stats!
  end

  private

  # DigitalOcean publishes around 1200 ranges, so parse them once per record.
  def cidr_ranges
    @cidr_ranges ||= Array(ip_ranges).filter_map { |range| Report::Network.ip(range) }
  end

  def update_response_stats!
    acknowledged = submissions.where.not(acknowledged_at: nil)
    return if acknowledged.empty?

    avg_hours = acknowledged.average(
      Arel.sql("EXTRACT(EPOCH FROM (acknowledged_at - sent_at)) / 3600")
    )
    update!(avg_response_hours: avg_hours) if avg_hours
  end
end
