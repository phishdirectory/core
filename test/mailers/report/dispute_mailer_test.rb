# frozen_string_literal: true

require "test_helper"

# These go to the person who disputed a case, so each one has to reach them,
# ask for replies on the case address and join their thread.
class Report::DisputeMailerTest < ActionMailer::TestCase
  setup do
    @case = create_test_report_case
    @email = @case.emails.create!(direction: "inbound", from_address: "owner@site.example",
                                  subject: "Wrong flag", parsed_data: { "message_id" => "abc@site.example" })
    @dispute, = Report::CaseDispute.open_or_continue!(@case, @email, verified: true)
  end

  test "the acknowledgement is an automatic reply in the sender's thread" do
    mail = Report::DisputeMailer.with(dispute: @dispute, email: @email).received

    assert_equal [ "owner@site.example" ], mail.to
    assert_equal [ @case.email_address ], mail.reply_to
    assert_equal "auto-replied", mail.header["Auto-Submitted"].value
    assert_equal "abc@site.example", mail.in_reply_to
    assert_includes mail.text_part.body.decoded, @case.case_number
  end

  test "the upheld answer gives the reason" do
    @dispute.update!(resolution_note: "The page asks for card numbers.")

    mail = Report::DisputeMailer.with(dispute: @dispute).upheld

    assert_includes mail.text_part.body.decoded, "The page asks for card numbers."
    assert_equal "abc@site.example", mail.in_reply_to
  end

  test "a delivered answer is kept on the case" do
    assert_difference -> { @dispute.emails.where(direction: "outbound").count } do
      Report::DisputeMailer.with(dispute: @dispute).overturned.deliver_now
    end
  end
end
