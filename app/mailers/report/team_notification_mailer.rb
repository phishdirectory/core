# frozen_string_literal: true

module Report
  # Tells the phish.directory team when a report needs a person.
  class TeamNotificationMailer < ApplicationMailer
    default from: email_address_with_name(Report::Identity::SENDER_EMAIL, "#{Report::Identity::ORG} Reports"),
            to: -> { Report::Identity.team_email }

    # No abuse contact matched, so the case has to be reported by hand.
    def manual_review_required
      @case = params[:case]
      @domain = @case.domain_name
      @reason = params[:reason]

      if @case.manual_review_pdf.attached?
        attachments["case_report_#{@case.case_number}.pdf"] = @case.manual_review_pdf.download
      end

      mail(subject: env_subject("[Manual Review Required] #{@domain} - Case #{@case.case_number}"))
    end

    # A web form or vendor API turned the report down until its attempts ran
    # out, so the report has to be sent by hand and the handler fixed.
    def delivery_failure
      @submission = params[:submission]
      @case = @submission.case
      @contact = @submission.abuse_contact
      @error = params[:error]
      @domain = @case.domain_name

      mail(subject: env_subject("[Report Failed] #{@contact.name} - Case #{@case.case_number}"))
    end

    # Someone disputes a case's classification. The case holds its reports
    # until a person upholds, overturns or dismisses the dispute.
    def case_disputed
      @dispute = params[:dispute]
      @email = params[:email]
      @follow_up = params[:follow_up]
      @case = @dispute.case

      label = @follow_up ? "Dispute follow-up" : "Dispute"
      mail(subject: env_subject("[#{label}] #{@case.domain_name} - Case #{@case.case_number}"))
    end

    def case_escalated
      @case = params[:case]
      @reason = params[:reason]

      mail(subject: env_subject("[Escalated] #{@case.domain_name} - Case #{@case.case_number}"))
    end
  end
end
