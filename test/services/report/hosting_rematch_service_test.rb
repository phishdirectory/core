# frozen_string_literal: true

require "test_helper"

class Report::HostingRematchServiceTest < ActiveJob::TestCase
  setup do
    @vercel = create_test_abuse_contact(name: "Vercel", hostname_patterns: [ "vercel.app" ])
    @service = Report::HostingRematchService.new(logger: Logger.new(StringIO.new))
  end

  def case_for(host)
    Report::Case.create!(
      reportable: Phish::Domain.create!(domain: host),
      verdict_snapshot: Verdict.create!(classification: "phishing", confidence_score: 0.95),
      confidence_at_creation: 0.95
    )
  end

  def without_network(&block)
    sweep = Struct.new(:x) { def sweep(_domain) = { "A" => [ "76.76.21.21" ] } }.new(nil)
    Report::DnsSweepService.stub(:new, ->(**) { sweep }, &block)
  end

  test "an open case on a platform host gets the platform's submission" do
    report_case = case_for("phish-#{SecureRandom.hex(3)}.vercel.app")

    added = without_network { @service.rematch!(report_case) }

    assert_equal [ @vercel ], added.map(&:abuse_contact)
    assert_enqueued_jobs 1, only: Report::SubmitReportJob
    assert_equal "Vercel", report_case.reload.domain_info["hosting_provider"]
  end

  test "a contact the case already reported to is not added twice" do
    report_case = case_for("phish-#{SecureRandom.hex(3)}.vercel.app")
    report_case.add_submission!(@vercel)

    added = without_network { @service.rematch!(report_case) }

    assert_empty added
    assert_equal 1, report_case.submissions.count
  end

  test "only open cases on platform hosts are picked" do
    tenant = case_for("phish-#{SecureRandom.hex(3)}.vercel.app")
    own_domain = case_for("bad-#{SecureRandom.hex(3)}.com")
    closed = case_for("closed-#{SecureRandom.hex(3)}.vercel.app")
    closed.update_columns(status: "resolved")

    picked = Report::HostingRematchService.each_platform_tenant_case.to_a

    assert_includes picked, tenant
    assert_not_includes picked, own_domain
    assert_not_includes picked, closed
  end
end
