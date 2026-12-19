# frozen_string_literal: true

namespace :report do
  desc "Backfill missing verdict snapshots for report cases"
  task backfill_verdicts: :environment do
    puts "Finding cases with missing verdict snapshots..."

    cases_fixed = 0
    cases_skipped = 0

    Report::Case.find_each do |report_case|
      if report_case.verdict_snapshot.present?
        cases_skipped += 1
        next
      end

      reportable = report_case.reportable
      unless reportable
        puts "  [SKIP] Case #{report_case.case_number}: reportable not found"
        cases_skipped += 1
        next
      end

      verdict = reportable.verdict
      unless verdict
        puts "  [SKIP] Case #{report_case.case_number}: reportable has no verdict"
        cases_skipped += 1
        next
      end

      snapshot = Verdict.create!(
        classification: verdict.classification || "phishing",
        confidence_score: verdict.confidence_score || report_case.confidence_at_creation,
        sources: verdict.sources || [],
        metadata: (verdict.metadata || {}).merge(
          backfilled: true,
          backfilled_at: Time.current.iso8601,
          original_verdict_id: verdict.id
        )
      )

      report_case.update!(verdict_snapshot: snapshot)

      puts "  [FIXED] Case #{report_case.case_number}: created verdict snapshot from #{reportable.class.name}"
      cases_fixed += 1
    end

    puts "\nDone! Fixed: #{cases_fixed}, Skipped: #{cases_skipped}"
  end

  desc "Backfill missing payload data for report submissions"
  task backfill_payloads: :environment do
    puts "Finding submissions with missing payloads..."

    submissions_fixed = 0
    submissions_skipped = 0

    Report::Submission.find_each do |submission|
      if submission.payload.present?
        submissions_skipped += 1
        next
      end

      payload = submission.case.report_payload

      if payload[:domain].blank? && payload[:classification].blank?
        puts "  [SKIP] Submission #{submission.public_id}: could not build payload"
        submissions_skipped += 1
        next
      end

      submission.update!(payload: payload)
      puts "  [FIXED] Submission #{submission.public_id}: populated payload"
      submissions_fixed += 1
    end

    puts "\nDone! Fixed: #{submissions_fixed}, Skipped: #{submissions_skipped}"
  end

  desc "Run all report data backfills"
  task backfill_all: [ :backfill_verdicts, :backfill_payloads ] do
    puts "\nAll backfills complete!"
  end

  desc "Report open cases on platform hosts (x.vercel.app) to the platform they missed. PER_HOUR=60 caps the sends to each contact per hour"
  task rematch_platform_tenants: :environment do
    # The pace is counted from this run's start. A second run while the sends
    # of the first still wait would start its count at zero and double the
    # rate, so it stops unless FORCE=1.
    waiting = SolidQueue::Job.where(class_name: "Report::SubmitReportJob", finished_at: nil)
                             .where("scheduled_at > ?", 1.minute.from_now).count
    if waiting.positive? && ENV["FORCE"] != "1"
      abort "#{waiting} report sends are still scheduled from an earlier run. Wait for them, or run with FORCE=1."
    end

    service = Report::HostingRematchService.new(logger: Logger.new($stdout))
    pacer = Report::HostingRematchService::Pacer.new(per_hour: ENV.fetch("PER_HOUR", "60").to_i)
    cases = 0
    added = 0
    failed = 0

    Report::HostingRematchService.each_platform_tenant_case do |report_case|
      cases += 1
      added += service.rematch!(report_case, pacer: pacer).size
    rescue StandardError => e
      failed += 1
      puts "  [FAILED] Case #{report_case.case_number}: #{e.class}: #{e.message}"
    end

    puts "Done! Cases checked: #{cases}, submissions added: #{added}, failed: #{failed}"
    puts "The last send is scheduled #{(pacer.span / 3600.0).round(1)} hours from now."
  end
end
