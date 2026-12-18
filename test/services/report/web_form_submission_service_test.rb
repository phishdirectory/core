# frozen_string_literal: true

require "test_helper"

class Report::WebFormSubmissionServiceTest < ActiveSupport::TestCase
  # Namecheap's form has a CAPTCHA, so it goes the way of any contact without
  # a handler: skipped, for a person to report by hand.
  test "a contact without a form handler is skipped" do
    report_case = create_test_report_case
    contact = create_test_abuse_contact(name: "Namecheap Abuse", method: :web_form, email: nil,
                                        web_form_url: "https://www.namecheap.com/support/abuse/")

    assert_equal :skipped, Report::WebFormSubmissionService.new(create_test_submission(report_case, contact)).deliver
  end
end
