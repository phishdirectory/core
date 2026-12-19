# frozen_string_literal: true

module Report
  # Tells the person who disputed a case what happens to it. Each mail asks
  # for replies to the case address, so a reply joins the same dispute.
  class DisputeMailer < ApplicationMailer
    default from: email_address_with_name(Report::Identity::SENDER_EMAIL, "#{Report::Identity::ORG} Reports")

    before_action :set_dispute
    after_deliver :record_on_case

    # Sent once, when the first email of a dispute arrives.
    def received
      # RFC 3834: an automatic answer, which other robots must not answer.
      headers["Auto-Submitted"] = "auto-replied"
      thread_onto(params[:email])

      dispute_mail("We received your dispute")
    end

    def upheld
      thread_onto(@dispute.first_email)

      dispute_mail("Your dispute was reviewed")
    end

    def overturned
      thread_onto(@dispute.first_email)

      dispute_mail("Your dispute was accepted")
    end

    private

    def set_dispute
      @dispute = params[:dispute]
      @case = @dispute.case
      @target = @case.url_value.presence || @case.domain_name
    end

    def dispute_mail(subject)
      mail(
        to: @dispute.from_address,
        reply_to: @case.email_address,
        subject: env_subject("#{subject} - #{@case.domain_name} - Case #{@case.case_number}")
      )
    end

    # Puts the answer in the same conversation as the sender's email.
    def thread_onto(email)
      message_id = email&.parsed_data&.dig("message_id")
      return if message_id.blank?

      headers["In-Reply-To"] = "<#{message_id}>"
      headers["References"] = "<#{message_id}>"
    end

    def record_on_case
      Report::CaseEmail.create_from_outbound!(case_record: @case, dispute: @dispute, mail: message)
    end
  end
end
