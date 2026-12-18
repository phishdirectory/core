# frozen_string_literal: true

module Report
  # One way of getting a submission to its abuse contact.
  #
  # A channel only does the sending. Report::SubmitReportJob owns everything
  # around it: state, attempts, retries and what happens after. #deliver
  # returns :sent or :skipped, and raises when the report did not get through.
  class DeliveryService < BaseService
    attr_reader :submission

    def initialize(submission, logger: Rails.logger)
      super(logger: logger)
      @submission = submission
    end

    # @return [Symbol] :sent or :skipped
    def deliver
      raise NotImplementedError
    end

    # Called once the submission has failed for good.
    def permanently_failed(error); end

    private

    def report_case
      submission.case
    end

    def abuse_contact
      submission.abuse_contact
    end

    def payload
      @payload ||= submission.report_payload
    end
  end
end
