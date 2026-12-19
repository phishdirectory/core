# frozen_string_literal: true

class Report::CaseEmail < ApplicationRecord
  self.table_name = "report_case_emails"

  include EncodedIds::UuidIdentifiable

  set_public_id_prefix "rce"

  belongs_to :case, class_name: "Report::Case"
  belongs_to :submission, class_name: "Report::Submission", optional: true
  belongs_to :dispute, class_name: "Report::CaseDispute", optional: true, inverse_of: :emails
  belongs_to :action_mailbox_inbound_email,
             class_name: "ActionMailbox::InboundEmail",
             optional: true

  # Copied off the inbound email before Action Mailbox incinerates it
  has_many_attached :attachments

  enum :direction, {
    inbound: "inbound",
    outbound: "outbound"
  }, prefix: true

  validates :direction, presence: true

  before_validation :set_received_at, on: :create

  def body_preview(length: 200)
    text = body_text.presence || ActionController::Base.helpers.strip_tags(body_html)
    text&.truncate(length)
  end

  # Ticket and case numbers the recipient quotes, which their desk files the
  # report under.
  def extract_reference_numbers
    text = [ subject, body_text ].compact.join(" ")

    patterns = [
      /ticket[:\s#]*(\w+-?\d+)/i,
      /case[:\s#]*(\w+-?\d+)/i,
      /ref[:\s#]*(\w+-?\d+)/i,
      /incident[:\s#]*(\w+-?\d+)/i,
      /#(\d{5,})/
    ]

    references = patterns.flat_map do |pattern|
      text.scan(pattern).flatten
    end

    references.uniq
  end

  def update_submission_reference!
    return unless submission && direction_inbound?

    refs = extract_reference_numbers
    return if refs.empty?

    submission.update!(submission_reference: refs.first) unless submission.submission_reference.present?
  end

  CLOUDFLARE_DOMAINS = %w[cloudflare.com cloudflare.net].freeze

  # The sender domain itself or a subdomain of it: evilcloudflare.com is not
  # Cloudflare, and its body would name the hosting contact.
  def from_cloudflare?
    domain = from_address.to_s.split("@").last.to_s.downcase
    CLOUDFLARE_DOMAINS.any? { |cf| domain == cf || domain.end_with?(".#{cf}") }
  end

  # Extract real hosting provider info from Cloudflare response
  # Cloudflare abuse responses typically include:
  #   "The actual host of this site appears to be:"
  #   "IP Address: x.x.x.x"
  #   "Hosting Provider: Example Hosting Inc"
  #   "Abuse Email: abuse@example.com"
  def extract_hosting_info
    return nil unless from_cloudflare?

    text = body_text.presence || ActionController::Base.helpers.strip_tags(body_html)
    return nil if text.blank?

    info = {}

    if (match = text.match(/IP\s*Address:\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/i))
      info[:ip_address] = match[1]
    end

    if (match = text.match(/Hosting\s*Provider:\s*(.+?)(?:\n|$)/i))
      info[:hosting_provider] = match[1].strip
    end

    if (match = text.match(/Abuse\s*(?:Email|Contact):\s*([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i))
      info[:abuse_email] = match[1].downcase
    end

    # Alternative patterns Cloudflare might use
    if info[:abuse_email].blank? && (match = text.match(/contact\s+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\s+for\s+abuse/i))
      info[:abuse_email] = match[1].downcase
    end

    info[:abuse_email].present? ? info : nil
  end

  def self.create_from_outbound!(case_record:, mail:, submission: nil, dispute: nil)
    create!(
      case: case_record,
      submission: submission,
      dispute: dispute,
      direction: :outbound,
      from_address: mail.from&.first,
      to_addresses: Array(mail.to),
      cc_addresses: Array(mail.cc),
      subject: mail.subject,
      body_text: mail.text_part&.body&.decoded,
      body_html: mail.html_part&.body&.decoded,
      received_at: Time.current
    )
  end

  # Keeps everything from an inbound email before Action Mailbox incinerates it
  def self.create_from_inbound!(case_record:, submission: nil, inbound_email:)
    mail = inbound_email.mail

    email = create!(
      case: case_record,
      submission: submission,
      action_mailbox_inbound_email: inbound_email,
      direction: :inbound,
      from_address: mail.from&.first,
      to_addresses: Array(mail.to),
      cc_addresses: Array(mail.cc),
      subject: mail.subject,
      body_text: extract_text_body(mail),
      body_html: mail.html_part&.body&.decoded,
      received_at: mail.date || Time.current,
      parsed_data: extract_headers(mail)
    )

    preserve_attachments!(email, mail)

    email.update_submission_reference!
    email
  end

  def self.extract_text_body(mail)
    if mail.multipart?
      mail.text_part&.body&.decoded
    else
      mail.body&.decoded if mail.content_type&.start_with?("text/plain")
    end
  end

  def self.extract_headers(mail)
    {
      message_id: mail.message_id,
      in_reply_to: mail.in_reply_to,
      references: mail.references,
      reply_to: mail.reply_to&.first,
      return_path: mail.return_path,
      content_type: mail.content_type,
      x_mailer: mail.header["X-Mailer"]&.to_s,
      received_spf: mail.header["Received-SPF"]&.to_s
    }.compact
  end

  def self.preserve_attachments!(email, mail)
    return unless mail.attachments.any?

    mail.attachments.each do |attachment|
      # Inline images are part of the HTML body, not attachments.
      next if attachment.content_disposition&.include?("inline") && attachment.content_type&.start_with?("image/")

      email.attachments.attach(
        io: StringIO.new(attachment.body.decoded),
        filename: attachment.filename.presence || "attachment",
        content_type: attachment.content_type&.split(";")&.first || "application/octet-stream"
      )
    # A broken attachment must not lose the email. The mail gem's decoders
    # raise no common error class (ArgumentError, EncodingError, its own
    # parse errors), so this stays broad.
    rescue StandardError => e
      Rails.logger.warn("[CaseEmail] Failed to preserve attachment #{attachment.filename}: #{e.message}")
    end
  end

  private

  def set_received_at
    self.received_at ||= Time.current
  end
end
