# frozen_string_literal: true

require "test_helper"

class Report::HostingRematchServiceTest < ActiveJob::TestCase
  setup do
    Flipper.enable(:auto_reporting)
    @vercel = create_test_abuse_contact(name: "Vercel", hostname_patterns: [ "vercel.app" ])
    @trusted = create_test_abuse_contact(name: "Trusted Co", contact_type: :security_vendor)
    @service = Report::HostingRematchService.new(logger: Logger.new(StringIO.new))
  end

  teardown { Flipper.disable(:auto_reporting) }

  def case_for(host, classification: "phishing")
    domain = Phish::Domain.create!(domain: host)
    domain.update!(verdict: Verdict.create!(classification: classification, confidence_score: 0.95))

    Report::Case.create!(
      reportable: domain,
      verdict_snapshot: Verdict.create!(classification: "phishing", confidence_score: 0.95),
      confidence_at_creation: 0.95
    )
  end

  # A case that went out to the trusted contacts and is waiting on them.
  def submitting_case_for(host)
    report_case = case_for(host)
    report_case.add_submission!(@trusted)
    report_case.start_submitting!
    report_case
  end

  def tenant = "phish-#{SecureRandom.hex(3)}.vercel.app"

  def without_network(&block)
    sweep = Struct.new(:x) { def sweep(_domain) = { "A" => [ "76.76.21.21" ] } }.new(nil)
    Report::DnsSweepService.stub(:new, ->(**) { sweep }) do
      Phish::RdapRecord.stub(:fetch, nil) { Whois.stub(:whois, nil, &block) }
    end
  end

  test "a case that already went out gets the platform's submission queued" do
    report_case = submitting_case_for(tenant)

    added = without_network { @service.rematch!(report_case) }

    assert_equal [ @vercel ], added.map(&:abuse_contact)
    assert_enqueued_with job: Report::SubmitReportJob, args: [ added.first.id ]
    assert_no_enqueued_jobs only: Report::ProcessCaseJob
    assert_equal "Vercel", report_case.reload.domain_info["hosting_provider"]
  end

  test "a case that never started is started here, and leaves manual review" do
    report_case = case_for(tenant)
    report_case.mark_for_manual_review!("No abuse contacts found")

    added = without_network { @service.rematch!(report_case) }

    assert_equal [ @vercel ], added.map(&:abuse_contact)
    assert_enqueued_with job: Report::SubmitReportJob, args: [ added.first.id ]
    assert_no_enqueued_jobs only: Report::ProcessCaseJob
    assert report_case.reload.submitting?
    assert_not report_case.requires_manual_review
  end

  test "a contact the case already reported to is not added twice" do
    report_case = submitting_case_for(tenant)
    report_case.add_submission!(@vercel)

    added = without_network { @service.rematch!(report_case) }

    assert_empty added
    assert_no_enqueued_jobs
  end

  test "a site no longer judged phishing is not reported" do
    report_case = case_for(tenant, classification: "clean")

    assert_empty without_network { @service.rematch!(report_case) }
    assert_equal 0, report_case.submissions.count
  end

  test "nothing is reported while auto reporting is off" do
    Flipper.disable(:auto_reporting)
    report_case = case_for(tenant)

    assert_empty without_network { @service.rematch!(report_case) }
  end

  test "only open cases on platform hosts are picked" do
    on_platform = case_for(tenant)
    own_domain = case_for("bad-#{SecureRandom.hex(3)}.com")
    closed = case_for(tenant)
    closed.update_columns(status: "resolved")

    picked = Report::HostingRematchService.each_platform_tenant_case.to_a

    assert_includes picked, on_platform
    assert_not_includes picked, own_domain
    assert_not_includes picked, closed
  end

  test "a second run adds nothing and sends nothing" do
    report_case = case_for(tenant)
    without_network { @service.rematch!(report_case) }
    clear_enqueued_jobs

    assert_empty without_network { @service.rematch!(report_case) }
    assert_no_enqueued_jobs
  end

  test "a discarded site is not reported" do
    report_case = case_for(tenant)
    report_case.reportable.discard

    assert_empty without_network { @service.rematch!(report_case) }
  end

  test "a verdict below the reporting threshold is not reported" do
    report_case = case_for(tenant)
    report_case.reportable.verdict.update!(confidence_score: 0.1)

    assert_empty without_network { @service.rematch!(report_case) }
  end

  test "a pacer spreads the sends to one contact over the hour" do
    pacer = Report::HostingRematchService::Pacer.new(per_hour: 2)
    cases = Array.new(3) { submitting_case_for(tenant) }

    travel_to Time.current do
      without_network { cases.each { |report_case| @service.rematch!(report_case, pacer: pacer) } }

      scheduled = enqueued_jobs.select { |job| job["job_class"] == "Report::SubmitReportJob" }
                               .map { |job| job["scheduled_at"] ? Time.iso8601(job["scheduled_at"]) - Time.current : 0 }
      assert_equal [ 0, 1800, 3600 ], scheduled.map(&:round).sort
    end
    assert_in_delta 3600, pacer.span, 1
  end

  test "each contact has its own pace" do
    pacer = Report::HostingRematchService::Pacer.new(per_hour: 1)

    assert_equal 0, pacer.wait_for(@vercel)
    assert_equal 0, pacer.wait_for(@trusted)
    assert_equal 1.hour, pacer.wait_for(@vercel)
  end

  test "a case that never started sends each submission on its own contact's turn" do
    pacer = Report::HostingRematchService::Pacer.new(per_hour: 1)
    pacer.wait_for(@vercel)
    report_case = case_for(tenant)

    travel_to Time.current do
      added = without_network { @service.rematch!(report_case, pacer: pacer) }

      job = enqueued_jobs.find { |queued| queued["job_class"] == "Report::SubmitReportJob" }
      assert_equal [ added.first.id ], job["arguments"]
      assert_in_delta 3600, Time.iso8601(job["scheduled_at"]) - Time.current, 1
    end
    assert_no_enqueued_jobs only: Report::ProcessCaseJob
  end

  test "a pending case with submissions waits for its own ProcessCaseJob" do
    report_case = case_for(tenant)
    earlier = report_case.add_submission!(@trusted)

    added = without_network { @service.rematch!(report_case) }

    assert report_case.reload.pending?
    assert_equal [ @vercel ], added.map(&:abuse_contact)
    Report::ProcessCaseJob.perform_now(report_case.id)
    assert_enqueued_with job: Report::SubmitReportJob, args: [ earlier.id ]
  end
end
