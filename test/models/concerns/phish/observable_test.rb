# frozen_string_literal: true

require "test_helper"

class Phish::ObservableTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  setup do
    @domain = Phish::Domain.create!(domain: "verdict-#{SecureRandom.hex(4)}.com")
  end

  def result_for(verdict, confidence: 0.9, reason: nil)
    details = { service_results: [ { service: "fake", verdict: verdict, confidence: confidence } ] }
    details[:reason] = reason if reason
    { verdict: verdict, confidence: confidence, details: details }
  end

  # ===========================================
  # Trusted source submissions
  # ===========================================

  test "record_trusted_verdict! records the classification the source supplied" do
    verdict = @domain.record_trusted_verdict!(
      classification: "phishing", confidence: 0.8, source: "service:partner"
    )

    assert_equal "phishing", verdict.classification
    assert_in_delta 0.8, verdict.confidence_score, 0.001
    assert_equal "service:partner", verdict.metadata["trusted_source"]
    assert_equal [ "service:partner" ], verdict.sources.map { |s| s["service"] }

    @domain.reload
    assert_equal verdict, @domain.verdict
    assert @domain.last_checked_at.present?
  end

  test "record_trusted_verdict! replaces an aggregator verdict rather than adding one" do
    aggregated = @domain.record_check!(result_for("clean"))
    trusted = @domain.reload.record_trusted_verdict!(
      classification: "phishing", confidence: 1.0, source: "service:partner"
    )

    assert_equal aggregated.id, trusted.id
    assert_equal "phishing", trusted.classification
    assert_not trusted.metadata.key?("service_results")
  end

  # ===========================================
  # Creating and updating
  # ===========================================

  test "creates a verdict for a record that has none" do
    verdict = @domain.record_check!(result_for("phishing"))

    assert_equal "phishing", verdict.classification
    assert_in_delta 0.9, verdict.confidence_score, 0.001

    @domain.reload
    assert_equal verdict, @domain.verdict
    assert @domain.last_checked_at.present?
  end

  test "updates the existing verdict in place rather than creating a second one" do
    first = @domain.record_check!(result_for("suspicious", confidence: 0.5))
    second = @domain.reload.record_check!(result_for("phishing", confidence: 0.95))

    assert_equal first.id, second.id
    assert_equal "phishing", second.classification
    assert_in_delta 0.95, second.confidence_score, 0.001
  end

  test "stores service results as sources and the full details as metadata" do
    verdict = @domain.record_check!(result_for("clean", confidence: 0.8))

    assert_equal 1, verdict.sources.size
    assert_equal "fake", verdict.sources.first["service"]
    assert verdict.metadata.key?("service_results")
  end

  test "records unknown when the record has no verdict yet" do
    verdict = @domain.record_check!(result_for("unknown", confidence: 0.0))

    assert_equal "unknown", verdict.classification
    assert_equal verdict, @domain.reload.verdict
  end

  # ===========================================
  # Downgrade protection
  #
  # An outage makes every service fail at once, which the aggregator reports as
  # "unknown". That must never erase a verdict we already established.
  # ===========================================

  test "keeps an existing phishing verdict when a check returns unknown" do
    @domain.record_check!(result_for("phishing", confidence: 0.95))
    checked_at = @domain.reload.last_checked_at

    kept = @domain.record_check!(
      result_for("unknown", confidence: 0.0, reason: "All 8 service(s) failed")
    )

    assert_equal "phishing", kept.classification
    assert_in_delta 0.95, kept.confidence_score, 0.001

    @domain.reload
    assert_equal "phishing", @domain.verdict.classification
    assert_equal checked_at.to_i, @domain.last_checked_at.to_i,
                 "a check that learned nothing must not count as a successful check"
  end

  test "keeps suspicious, clean and protected verdicts from being erased by unknown" do
    %w[suspicious clean protected].each do |classification|
      domain = Phish::Domain.create!(domain: "keep-#{SecureRandom.hex(4)}.com")
      if classification == "protected"
        Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: domain.domain,
                                  protected_by: create_test_user(access_level: :admin))
      end
      domain.record_check!(result_for(classification, confidence: 0.7))

      domain.record_check!(result_for("unknown", confidence: 0.0))

      assert_equal classification, domain.reload.verdict.classification,
                   "#{classification} should survive an unknown result"
    end
  end

  test "allows unknown to replace an existing unknown" do
    @domain.record_check!(result_for("unknown", confidence: 0.0))

    verdict = @domain.reload.record_check!(result_for("unknown", confidence: 0.0))

    assert_equal "unknown", verdict.classification
  end

  test "a real verdict still replaces an existing one in either direction" do
    @domain.record_check!(result_for("phishing", confidence: 0.95))

    verdict = @domain.reload.record_check!(result_for("clean", confidence: 0.85))

    assert_equal "clean", verdict.classification,
                 "only unknown is blocked; a real reassessment must still apply"
  end

  test "an email keeps its verdict when a check returns unknown, like every other kind" do
    email = Phish::Email.create!(email: "keep-#{SecureRandom.hex(4)}@example.com")
    email.record_check!(result_for("phishing"))

    email.record_check!(result_for("unknown", confidence: 0.0))

    assert_equal "phishing", email.reload.verdict.classification
  end

  # ===========================================
  # Checking
  # ===========================================

  class FakeAggregator
    attr_reader :calls

    def initialize(result)
      @result = result
      @calls = []
    end

    def check(model, value)
      @calls << [ model, value ]
      @result
    end

    def ask(model, value, service_name)
      @calls << [ :ask, model, value, service_name ]
      { service: service_name, verdict: @result[:verdict], confidence: @result[:confidence], details: {} }
    end

    def recheck(model, value, service_name, previous_results:, answer: nil)
      @calls << [ model, value, service_name, previous_results, answer ]
      @result
    end
  end

  test "check! asks the aggregator about the record's own value and kind" do
    aggregator = FakeAggregator.new(result_for("clean"))

    @domain.check!(aggregator: aggregator)

    assert_equal [ [ Phish::Domain, @domain.domain ] ], aggregator.calls
    assert_equal "clean", @domain.reload.verdict.classification
  end

  test "check! schedules a retry for every rate limited vendor" do
    result = result_for("clean")
    result[:details][:rate_limited_services] = [ { service: "virustotal", retry_after: 30 } ]

    assert_enqueued_with(
      job: PhishServiceRetryJob,
      args: [ { record_type: "domain", record_id: @domain.id, service_name: "virustotal" } ]
    ) do
      @domain.check!(aggregator: FakeAggregator.new(result))
    end
  end

  test "check! waits the vendor's retry_after before the retry" do
    result = result_for("clean")
    result[:details][:rate_limited_services] = [ { service: "walshy", retry_after: 60 } ]

    freeze_time do
      assert_enqueued_with(job: PhishServiceRetryJob, at: 60.seconds.from_now) do
        @domain.check!(aggregator: FakeAggregator.new(result))
      end
    end
  end

  # A daily quota that ran out answers "retry after a day". The next check of
  # a stale verdict asks that vendor again anyway, and a day of retries would
  # all fire at the hour the quota comes back and spend it at once.
  test "check! schedules no retry for a vendor that cannot answer within the hour" do
    result = result_for("clean")
    result[:details][:rate_limited_services] = [
      { service: "virustotal", retry_after: 86_400 },
      { service: "ipqualityscore", retry_after: 1.hour.to_i + 1 }
    ]

    assert_no_enqueued_jobs(only: PhishServiceRetryJob) do
      @domain.check!(aggregator: FakeAggregator.new(result))
    end
  end

  test "check! still schedules a retry that waits exactly an hour" do
    result = result_for("clean")
    result[:details][:rate_limited_services] = [ { service: "walshy", retry_after: 1.hour.to_i } ]

    assert_enqueued_jobs(1, only: PhishServiceRetryJob) do
      @domain.check!(aggregator: FakeAggregator.new(result))
    end
  end

  test "a second check before the retry runs does not queue the same retry again" do
    result = result_for("clean")
    result[:details][:rate_limited_services] = [ { service: "walshy", retry_after: 60 } ]

    with_real_cache do
      assert_enqueued_jobs(1, only: PhishServiceRetryJob) do
        2.times { @domain.check!(aggregator: FakeAggregator.new(result)) }
      end
    end
  end

  # Retries run at low priority and can wait in a backlog long after their
  # scheduled time. The marker must outlast that, or duplicates build up again.
  test "a retry still waiting in a backlog is not queued again" do
    result = result_for("clean")
    result[:details][:rate_limited_services] = [ { service: "walshy", retry_after: 60 } ]

    with_real_cache do
      assert_enqueued_jobs(1, only: PhishServiceRetryJob) do
        @domain.check!(aggregator: FakeAggregator.new(result))
        travel 3.hours
        @domain.check!(aggregator: FakeAggregator.new(result))
      end
    end
  end

  test "once the retry has started, a new rate limit queues a new retry" do
    result = result_for("clean")
    result[:details][:rate_limited_services] = [ { service: "walshy", retry_after: 60 } ]

    with_real_cache do
      @domain.check!(aggregator: FakeAggregator.new(result))
      Phish::ServiceFactory.stub(:build, SilentService.new) do
        perform_enqueued_jobs(only: PhishServiceRetryJob)
      end

      assert_enqueued_jobs(1, only: PhishServiceRetryJob) do
        @domain.check!(aggregator: FakeAggregator.new(result))
      end
    end
  end

  test "each rate limited vendor of a record gets its own retry" do
    result = result_for("clean")
    result[:details][:rate_limited_services] = [
      { service: "walshy", retry_after: 60 },
      { service: "fish_fish", retry_after: 60 }
    ]

    with_real_cache do
      assert_enqueued_jobs(2, only: PhishServiceRetryJob) do
        @domain.check!(aggregator: FakeAggregator.new(result))
      end
    end
  end

  test "check! schedules a collection for every pending scan" do
    result = result_for("unknown", confidence: 0.0)
    result[:details][:pending_scans] = [ { service: "cloudflare_radar", scan_id: "scan-xyz" } ]

    freeze_time do
      assert_enqueued_with(
        job: PhishScanCollectJob,
        args: [ {
          record_type: "domain", record_id: @domain.id, service_name: "cloudflare_radar", scan_id: "scan-xyz",
          checked_at: Time.current
        } ]
      ) do
        @domain.check!(aggregator: FakeAggregator.new(result))
      end
    end
  end

  test "recheck! scores a late answer without asking the vendor again" do
    aggregator = FakeAggregator.new(result_for("phishing"))
    answer = { service: "cloudflare_radar", verdict: "phishing", confidence: 0.9, details: {} }

    @domain.recheck!("cloudflare_radar", answer: answer, aggregator: aggregator)

    assert_equal [ [ Phish::Domain, @domain.domain, "cloudflare_radar", [], answer ] ], aggregator.calls
  end

  # Another worker can write a verdict after this record was loaded. The
  # recheck must score against what is stored now, not what it loaded.
  test "recheck! reads the verdict again under the lock" do
    stale = Phish::Domain.find(@domain.id)
    stale.verdict
    Phish::Domain.find(@domain.id).record_trusted_verdict!(classification: "clean", confidence: 1.0, source: "trusted-feed")
    answer = { service: "cloudflare_radar", verdict: "phishing", confidence: 0.9, details: {} }

    assert_nil stale.recheck!("cloudflare_radar", answer: answer, aggregator: FakeAggregator.new(result_for("phishing")))

    assert_equal "clean", @domain.reload.verdict.classification
  end

  test "recheck! with a late answer writes nothing for a protected record" do
    admin = create_test_user(access_level: :admin)
    Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: @domain.domain, protected_by: admin)
    answer = { service: "cloudflare_radar", verdict: "phishing", confidence: 0.9, details: {} }
    aggregator = FakeAggregator.new(result_for("phishing"))

    assert_nil @domain.recheck!("cloudflare_radar", answer: answer, aggregator: aggregator)

    assert_empty aggregator.calls
    assert_nil @domain.reload.verdict
  end

  test "check! tells the record when the outcome is phishing" do
    notified = false
    @domain.define_singleton_method(:after_phishing_verdict) { notified = true }

    @domain.check!(aggregator: FakeAggregator.new(result_for("phishing")))

    assert notified
  end

  test "recheck! hands the stored answers to the aggregator" do
    @domain.record_check!(result_for("suspicious", confidence: 0.5))
    aggregator = FakeAggregator.new(result_for("phishing"))

    @domain.reload.recheck!("virustotal", aggregator: aggregator)

    _model, _value, service_name, previous = aggregator.calls.last
    assert_equal "virustotal", service_name
    assert_equal "fake", previous.first[:service]
    assert_equal "phishing", @domain.reload.verdict.classification
  end

  test "recheck! leaves a verdict from a trusted source alone" do
    @domain.record_trusted_verdict!(classification: "phishing", confidence: 1.0, source: "trusted-feed")
    aggregator = FakeAggregator.new(result_for("clean"))

    assert_nil @domain.reload.recheck!("virustotal", aggregator: aggregator)

    assert_empty aggregator.calls
    assert_equal "phishing", @domain.reload.verdict.classification
    assert_equal "trusted-feed", @domain.verdict.trusted_source
  end

  # ===========================================
  # Normalization
  # ===========================================

  test "a URL with an upper case scheme does not get a second scheme" do
    assert_equal "http://evil.example.com/Login", Phish::Url.normalize("HTTP://EVIL.example.com/Login")
  end

  test "a blank domain normalizes to blank instead of raising" do
    assert_equal "", Phish::Domain.normalize("")
  end

  test "a domain is cut out of a pasted link" do
    assert_equal "evil.example.com", Phish::Domain.normalize(" https://user@Evil.Example.com:8443/a?b#c ")
  end

  test "a protection entered as a link protects the domain" do
    admin = create_test_user(access_level: :admin)
    Phish::Protection.create!(protectable_type: "Phish::Domain", protectable_value: "https://Protected-Example.com/login", protected_by: admin)

    assert Phish::Domain.protection_for("protected-example.com")
  end

  test "a protection that is not a valid value of its type is rejected" do
    admin = create_test_user(access_level: :admin)
    protection = Phish::Protection.new(protectable_type: "Phish::Domain", protectable_value: "not a domain", protected_by: admin)

    assert_not protection.valid?
  end

  test "refresh! reports an outage as a failure" do
    outage = { verdict: "unknown", confidence: 0.0, details: { all_services_failed: true } }

    Phish::AggregatorService.stub(:new, FakeAggregator.new(outage)) do
      assert_not @domain.refresh!
    end
  end

  test "refresh! does not check a fresh record" do
    @domain.update!(last_checked_at: 1.minute.ago)

    Phish::AggregatorService.stub(:new, -> { raise "should not check" }) do
      assert @domain.refresh!
    end
  end

  private

  # A vendor that still has nothing to say when the retry asks it.
  class SilentService
    def service_name = "walshy"

    def check_domain(_value) = nil
  end

  # The test environment uses a null store, which cannot hold the
  # de-duplication marker of enqueue_once.
  def with_real_cache
    original = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new
    yield
  ensure
    Rails.cache = original
  end
end
