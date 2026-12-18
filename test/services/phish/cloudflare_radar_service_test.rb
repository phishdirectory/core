# frozen_string_literal: true

require "test_helper"

class Phish::CloudflareRadarServiceTest < ActiveSupport::TestCase
  ACCOUNT_ID = "test_account"

  class TestableCloudflareRankingService < Phish::CloudflareRankingService
    private

    def credentials
      { api_token: "test_token" }
    end
  end

  class TestableCloudflareRadarService < Phish::CloudflareRadarService
    private

    def credentials
      { api_token: "test_token", account_id: ACCOUNT_ID }
    end

    def ranking_service
      @ranking_service ||= TestableCloudflareRankingService.new(logger: logger)
    end
  end

  setup do
    @service = TestableCloudflareRadarService.new

    # Popularity is enrichment, so most tests do not care about it. Unranked is
    # the honest default for a domain Radar has never seen.
    stub_request(:get, %r{radar/ranking/domain/})
      .to_return(status: 404, body: "{}", headers: { "Content-Type" => "application/json" })
  end

  test "service_name returns cloudflare_radar for the real service" do
    assert_equal "cloudflare_radar", Phish::CloudflareRadarService.new.service_name
  end

  test "check_domain returns phishing when the phishing processor fired" do
    stub_submit("scan-1")
    stub_report("scan-1", report_body(
      uuid: "scan-1",
      url: "https://evil.com",
      malicious: true,
      phishing: [ "phishing" ],
      categories: [ { "id" => 151, "name" => "Phishing" } ]
    ))

    result = @service.check_domain("evil.com")

    assert_equal "phishing", result[:verdict]
    assert_equal 0.9, result[:confidence]
    assert_equal "scan-1", result[:details][:scan_id]
    assert_equal [ "phishing" ], result[:details][:phishing]
    assert_equal [ "Phishing" ], result[:details][:categories]
    assert_equal "cloudflare_radar", result[:details][:source]
    assert_equal "evil.com", result[:details][:domain]
  end

  test "check_domain returns suspicious when malicious without a phishing detail" do
    stub_submit("scan-2")
    stub_report("scan-2", report_body(uuid: "scan-2", url: "https://malware.com", malicious: true))

    result = @service.check_domain("malware.com")

    assert_equal "suspicious", result[:verdict]
    assert_equal 0.75, result[:confidence]
  end

  test "check_domain returns clean when the scanner found nothing" do
    stub_submit("scan-3")
    stub_report("scan-3", report_body(uuid: "scan-3", url: "https://safe.com", malicious: false))

    result = @service.check_domain("safe.com")

    assert_equal "clean", result[:verdict]
    assert_equal 0.6, result[:confidence]
    assert_nil result[:details][:popularity_tier]
  end

  # Regression: the live API returns {"data" => []} for a site with no phishing
  # finding. Array() turns that Hash into [["data", []]], which is non-empty,
  # and classified cloudflare.com as phishing at 0.9 confidence.
  test "check_domain does not read an empty phishing envelope as a detection" do
    stub_submit("scan-envelope")
    stub_report("scan-envelope", report_body(
      uuid: "scan-envelope", url: "https://cloudflare.com", malicious: false
    ))

    result = @service.check_domain("cloudflare.com")

    assert_equal "clean", result[:verdict]
    assert_empty result[:details][:phishing]
  end

  test "check_domain accepts a detection from the phishing_v2 processor" do
    stub_submit("scan-v2")
    stub_report("scan-v2", report_body(
      uuid: "scan-v2", url: "https://newevil.com", malicious: true, phishing_v2: [ "brand-impersonation" ]
    ))

    result = @service.check_domain("newevil.com")

    assert_equal "phishing", result[:verdict]
    assert_equal [ "brand-impersonation" ], result[:details][:phishing]
  end

  # The scanner reports malicious=false for everything it has no opinion on,
  # so a clean vote has to be backed by hasVerdicts.
  test "check_domain returns unknown when the scanner holds no verdicts" do
    stub_submit("scan-noverdict")
    stub_report("scan-noverdict", report_body(
      uuid: "scan-noverdict", url: "https://nothing.com", malicious: false, has_verdicts: false
    ))
    stub_ranking("nothing.com", rank: 5, bucket: "200")

    result = @service.check_domain("nothing.com")

    assert_equal "unknown", result[:verdict]
    assert_equal 0.0, result[:confidence]
    assert_equal false, result[:details][:has_verdicts]
  end

  test "check_domain reads categories from the primary host entry" do
    stub_submit("scan-cats")
    stub_report("scan-cats", report_body(
      uuid: "scan-cats",
      url: "https://cloudflare.com",
      malicious: false,
      categories: host_categories("www.cloudflare.com", [ "Technology", "Technology" ])
    ))

    result = @service.check_domain("cloudflare.com")

    assert_equal [ "Technology" ], result[:details][:categories]
  end

  test "check_domain records url category risks" do
    stub_submit("scan-risk")
    stub_report("scan-risk", report_body(
      uuid: "scan-risk", url: "https://risky.com", malicious: true, risks: [ { "name" => "Phishing" } ]
    ))

    result = @service.check_domain("risky.com")

    assert_equal [ { "name" => "Phishing" } ], result[:details][:risks]
  end

  test "check_domain raises clean confidence for a heavily used domain" do
    stub_submit("scan-4")
    stub_report("scan-4", report_body(uuid: "scan-4", url: "https://google.com", malicious: false))
    stub_ranking("google.com", rank: 1, bucket: "1000")

    result = @service.check_domain("google.com")

    assert_equal "clean", result[:verdict]
    assert_equal 0.8, result[:confidence]
    assert_equal "top", result[:details][:popularity_tier]
    assert_equal 1, result[:details][:rank]
  end

  test "check_domain does not lower a phishing verdict for a popular domain" do
    stub_submit("scan-5")
    stub_report("scan-5", report_body(
      uuid: "scan-5", url: "https://popular.com", malicious: true, phishing: [ "phishing" ]
    ))
    stub_ranking("popular.com", rank: 12, bucket: "1000")

    result = @service.check_domain("popular.com")

    assert_equal "phishing", result[:verdict]
    assert_equal 0.9, result[:confidence]
    assert_equal "top", result[:details][:popularity_tier]
  end

  test "check_domain returns unknown when the scanner has no verdict" do
    stub_submit("scan-6")
    stub_report("scan-6", report_body(uuid: "scan-6", url: "https://quiet.com", malicious: nil))

    result = @service.check_domain("quiet.com")

    assert_equal "unknown", result[:verdict]
    assert_equal 0.0, result[:confidence]
  end

  test "check_domain reports pending while a fresh scan is still running" do
    stub_submit("scan-7")
    stub_missing_report("scan-7")

    result = @service.check_domain("fresh.com")

    assert_equal "unknown", result[:verdict]
    assert_equal "pending", result[:details][:status]
    assert_requested :post, scan_url, times: 1
  end

  test "check_domain submits scans as unlisted so lookups stay off the public list" do
    stub_submit("scan-8")
    stub_missing_report("scan-8")

    @service.check_domain("private.com")

    assert_requested :post, scan_url,
                     body: { url: "https://private.com", visibility: "Unlisted" }.to_json,
                     times: 1
  end

  # Cloudflare answers 409 for a URL it scanned recently and returns the
  # existing scan in the error body. This is the common path for any domain
  # checked more than once, so it must produce a verdict, not a failure.
  test "check_domain reads the existing scan when the submit conflicts" do
    stub_conflict("existing-scan")
    stub_report("existing-scan", report_body(
      uuid: "existing-scan", url: "https://repeat.com", malicious: true, phishing: [ "phishing" ]
    ))

    result = @service.check_domain("repeat.com")

    assert_equal "phishing", result[:verdict]
    assert_equal "existing-scan", result[:details][:scan_id]
  end

  test "check_domain reports pending when a conflicting scan is not finished" do
    stub_conflict("queued-scan")
    stub_missing_report("queued-scan")

    result = @service.check_domain("queued.com")

    assert_equal "pending", result[:details][:status]
  end

  test "check_domain fails cleanly when a conflict carries no scan to read" do
    stub_request(:post, scan_url).to_return(
      status: 409,
      body: { message: "Submission unsuccessful", result: {} }.to_json,
      headers: { "Content-Type" => "application/json" }
    )

    result = @service.check_domain("nouuid.com")

    assert_equal "unknown", result[:verdict]
    assert_equal "pending", result[:details][:status]
  end

  test "check_domain normalizes the domain and scans it over https" do
    stub_submit("scan-12")
    stub_report("scan-12", report_body(uuid: "scan-12", url: "https://example.com", malicious: false))

    result = @service.check_domain("https://EXAMPLE.COM/login?next=1")

    assert_equal "clean", result[:verdict]
    assert_equal "example.com", result[:details][:domain]
    assert_requested :post, scan_url, body: hash_including("url" => "https://example.com")
  end

  test "check_url keeps the full path" do
    url = "https://example.com/login"
    stub_submit("scan-13")
    stub_report("scan-13", report_body(
      uuid: "scan-13", url: url, malicious: true, phishing: [ "phishing" ]
    ))

    result = @service.check_url(url)

    assert_equal "phishing", result[:verdict]
    assert_equal url, result[:details][:url]
    assert_requested :post, scan_url, body: hash_including("url" => url)
  end

  # A phishing page on a popular shared host must not get the host's clean boost.
  test "check_url does not borrow the popularity of its host" do
    url = "https://sites.google.com/view/login"
    stub_submit("scan-14")
    stub_report("scan-14", report_body(uuid: "scan-14", url: url, malicious: false))
    stub_ranking("sites.google.com", rank: 4, bucket: "1000")

    result = @service.check_url(url)

    assert_equal 0.6, result[:confidence]
    assert_nil result[:details][:popularity_tier]
    assert_not_requested :get, %r{radar/ranking/domain/}
  end

  test "check_domain still returns a verdict when the ranking lookup fails" do
    stub_submit("scan-15")
    stub_report("scan-15", report_body(uuid: "scan-15", url: "https://noping.com", malicious: false))
    stub_request(:get, %r{radar/ranking/domain/}).to_return(status: 500, body: "boom")

    result = @service.check_domain("noping.com")

    assert_equal "clean", result[:verdict]
    assert_equal 0.6, result[:confidence]
  end

  test "check_domain surfaces a real client error as a failure" do
    stub_request(:post, scan_url).to_return(status: 400, body: "{}")

    assert_raises(Phish::BaseService::ServiceError) { @service.check_domain("broken.com") }
  end

  test "check_domain caches a completed result" do
    original_cache = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new

    stub_submit("scan-16")
    stub_report("scan-16", report_body(
      uuid: "scan-16", url: "https://cached.com", malicious: true, phishing: [ "phishing" ]
    ))

    assert_equal "phishing", @service.check_domain("cached.com")[:verdict]
    assert_equal "phishing", @service.check_domain("cached.com")[:verdict]

    assert_requested :post, scan_url, times: 1
  ensure
    Rails.cache = original_cache
  end

  test "check_domain does not cache a pending result" do
    original_cache = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new

    stub_submit("scan-17")
    stub_missing_report("scan-17")

    assert_equal "pending", @service.check_domain("pending.com")[:details][:status]
    assert_equal "pending", @service.check_domain("pending.com")[:details][:status]

    assert_requested :post, scan_url, times: 2
  ensure
    Rails.cache = original_cache
  end

  # The pending result is the only handle on a scan that has not finished, so
  # the record can schedule a collection job for it.
  test "a pending result carries the scan id" do
    stub_submit("scan-pending")
    stub_missing_report("scan-pending")

    result = @service.check_domain("later.com")

    assert_equal "pending", result[:details][:status]
    assert_equal "scan-pending", result[:details][:scan_id]
  end

  test "collect reads a scan that has since finished" do
    stub_report("scan-later", report_body(
      uuid: "scan-later", url: "https://later.com", malicious: true, phishing: [ "phishing" ]
    ))

    result = @service.collect(scan_id: "scan-later", kind: :domain, key: "later.com")

    assert_equal "phishing", result[:verdict]
    assert_equal 0.9, result[:confidence]
    assert_equal "later.com", result[:details][:domain]
    assert_equal "https://radar.cloudflare.com/scan/scan-later", result[:details][:scan_url]
    assert_not_requested :post, scan_url
  end

  test "collect returns nil while the scan is still running" do
    stub_missing_report("scan-later")

    assert_nil @service.collect(scan_id: "scan-later", kind: :domain, key: "later.com")
  end

  test "collect returns nil without a scan id" do
    assert_nil @service.collect(scan_id: nil, kind: :domain, key: "later.com")
  end

  test "collect accepts the kind as a string, as the job passes it" do
    stub_report("scan-later", report_body(
      uuid: "scan-later", url: "https://later.com", malicious: false
    ))

    result = @service.collect(scan_id: "scan-later", kind: "domain", key: "later.com")

    assert_equal "clean", result[:verdict]
    assert_equal "later.com", result[:details][:domain]
  end

  # Collecting warms the same cache a synchronous check reads, so the verdict
  # is available immediately next time without another scan.
  test "collect caches the result for later checks" do
    original_cache = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new

    stub_report("scan-later", report_body(
      uuid: "scan-later", url: "https://later.com", malicious: true, phishing: [ "phishing" ]
    ))

    @service.collect(scan_id: "scan-later", kind: :domain, key: "later.com")

    assert_equal "phishing", @service.check_domain("later.com")[:verdict]
    assert_not_requested :post, scan_url
  ensure
    Rails.cache = original_cache
  end

  # A pasted magic link or reset token must not reach Cloudflare, whose
  # browser visit would also use it up.
  test "check_url sends the url without its query or fragment" do
    stub_submit("scan-private")
    stub_missing_report("scan-private")

    @service.check_url("https://example.com/reset?token=secret#step-2")

    assert_requested :post, scan_url, body: hash_including("url" => "https://example.com/reset")
  end

  # Phish::Url.normalize already drops user info; the scanner does not rely on it.
  test "the scan target drops user info, the query and the fragment" do
    assert_equal "https://example.com/login",
                 @service.send(:scan_target, "https://admin:hunter2@example.com/login?token=x#y")
  end

  # A kit can serve a decoy page to a visit without its parameter, so a clean
  # scan of the bare path says nothing about the URL that was asked about.
  test "check_url reports a clean scan of a url without its query as unknown" do
    stub_submit("scan-decoy")
    stub_report("scan-decoy", report_body(uuid: "scan-decoy", url: "https://example.com/login", malicious: false))

    result = @service.check_url("https://example.com/login?victim=abc")

    assert_equal "unknown", result[:verdict]
    assert_equal 0.0, result[:confidence]
  end

  test "check_url still reports phishing found on a url without its query" do
    stub_submit("scan-kit")
    stub_report("scan-kit", report_body(uuid: "scan-kit", url: "https://example.com/login", malicious: true, phishing: [ "phishing" ]))

    assert_equal "phishing", @service.check_url("https://example.com/login?victim=abc")[:verdict]
  end

  test "collect reports a clean scan of a url without its query as unknown" do
    stub_report("scan-decoy", report_body(uuid: "scan-decoy", url: "https://example.com/login", malicious: false))

    result = @service.collect(scan_id: "scan-decoy", kind: "url", key: "https://example.com/login?victim=abc")

    assert_equal "unknown", result[:verdict]
  end

  test "a report without verdicts is not cached" do
    original_cache = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new

    stub_submit("scan-quiet")
    stub_report("scan-quiet", report_body(uuid: "scan-quiet", url: "https://quiet.com", malicious: false, has_verdicts: false))

    assert_equal "unknown", @service.check_domain("quiet.com")[:verdict]
    @service.check_domain("quiet.com")

    assert_requested :post, scan_url, times: 2
  ensure
    Rails.cache = original_cache
  end

  test "collect does not cache a report without verdicts" do
    original_cache = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new

    stub_report("scan-quiet", report_body(uuid: "scan-quiet", url: "https://quiet.com", malicious: false, has_verdicts: false))
    @service.collect(scan_id: "scan-quiet", kind: :domain, key: "quiet.com")

    assert_nil Rails.cache.read("cloudflare_radar:domain:#{Digest::SHA256.hexdigest("quiet.com")}")
  ensure
    Rails.cache = original_cache
  end

  # Cloudflare will not take a new scan while it answers 409, so an old
  # existing scan is no answer: report pending, with nothing to collect.
  test "check_domain ignores an existing scan older than a day" do
    stub_conflict("old-scan")
    stub_report("old-scan", report_body(
      uuid: "old-scan", url: "https://repeat.com", malicious: true, phishing: [ "phishing" ], scanned_at: 2.days.ago
    ))

    result = @service.check_domain("repeat.com")

    assert_equal "unknown", result[:verdict]
    assert_equal "pending", result[:details][:status]
    assert_nil result[:details][:scan_id]
  end

  test "check_domain raises AuthenticationError when credentials are missing" do
    assert_raises(Phish::BaseService::AuthenticationError) do
      Phish::CloudflareRadarService.new.check_domain("example.com")
    end
  end

  test "the service is registered and runs on every check" do
    assert_instance_of Phish::CloudflareRadarService, Phish::ServiceFactory.build(:cloudflare_radar)
    assert_includes Phish::AggregatorService::DEFAULT_SERVICES.fetch("domain"), :cloudflare_radar
    assert_includes Phish::AggregatorService::DEFAULT_SERVICES.fetch("url"), :cloudflare_radar
  end

  private

  def scanner_base
    "https://api.cloudflare.com/client/v4/accounts/#{ACCOUNT_ID}/urlscanner/v2"
  end

  def scan_url
    "#{scanner_base}/scan"
  end

  # Mirrors the live success response: flat, with "result" holding the Radar
  # page URL rather than an object.
  def stub_submit(uuid)
    stub_request(:post, scan_url)
      .to_return(
        status: 200,
        body: {
          uuid: uuid,
          visibility: "unlisted",
          url: "https://example.com",
          result: "https://radar.cloudflare.com/scan/#{uuid}",
          message: "Submission successful"
        }.to_json,
        headers: { "Content-Type" => "application/json" }
      )
  end

  # Mirrors the live 409 body: the existing scan is nested under result.tasks.
  def stub_conflict(uuid)
    stub_request(:post, scan_url)
      .to_return(
        status: 409,
        body: {
          message: "Submission unsuccessful: website was recently scanned",
          status: 409,
          result: {
            tasks: [
              { uuid: uuid, url: "https://repeat.com", status: "Finished", visibility: "Unlisted" }
            ]
          }
        }.to_json,
        headers: { "Content-Type" => "application/json" }
      )
  end

  def stub_report(uuid, body)
    stub_request(:get, "#{scanner_base}/result/#{uuid}")
      .to_return(status: 200, body: body.to_json, headers: { "Content-Type" => "application/json" })
  end

  def stub_missing_report(uuid)
    stub_request(:get, "#{scanner_base}/result/#{uuid}")
      .to_return(status: 404, body: "{}", headers: { "Content-Type" => "application/json" })
  end

  def stub_ranking(domain, rank:, bucket:)
    body = {
      result: { details_0: { categories: [], bucket: bucket, rank: rank } },
      success: true
    }

    stub_request(:get, %r{radar/ranking/domain/#{Regexp.escape(domain)}})
      .to_return(status: 200, body: body.to_json, headers: { "Content-Type" => "application/json" })
  end

  # Mirrors the live report: every processor output sits under a "data"
  # envelope, and domainCategories lists each hostname with nested "content"
  # categories.
  def report_body(uuid:, url:, malicious:, has_verdicts: true, phishing: [], phishing_v2: [],
                  categories: [], risks: [], scanned_at: 1.hour.ago)
    {
      task: { uuid: uuid, url: url, time: scanned_at.iso8601, visibility: "Unlisted" },
      page: { url: url },
      verdicts: { overall: { malicious: malicious, hasVerdicts: has_verdicts, categories: [], tags: [] } },
      meta: {
        processors: {
          phishing: { data: phishing },
          phishing_v2: { data: phishing_v2 },
          domainCategories: { data: categories },
          urlCategories: { data: [ { name: url, risks: risks, content: [] } ] }
        }
      }
    }
  end

  # The shape the live API returns for domainCategories.
  def host_categories(host, names)
    [
      { "name" => "cdn.example.net", "isPrimary" => false },
      { "name" => host, "isPrimary" => true,
        "content" => names.map { |n| { "id" => 155, "super_category_id" => 26, "name" => n } } }
    ]
  end
end
