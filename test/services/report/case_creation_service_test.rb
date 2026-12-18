# frozen_string_literal: true

require "test_helper"

class Report::CaseCreationServiceTest < ActiveJob::TestCase
  setup do
    Flipper.enable(:auto_reporting)
    @host = create_test_abuse_contact(name: "Host Co", contact_type: :hosting)
    @registrar = create_test_abuse_contact(name: "Registrar Co", contact_type: :registrar, priority: 10)
  end

  teardown { Flipper.disable(:auto_reporting) }

  def phishing_domain(name)
    domain = Phish::Domain.create!(domain: name)
    domain.update!(verdict: Verdict.create!(classification: "phishing", confidence_score: 0.95))
    domain
  end

  def cache_lookup(name)
    Report::DomainLookup.create!(
      domain: name,
      matched_hosting_contact: @host,
      matched_registrar_contact: @registrar,
      expires_at: 1.hour.from_now
    )
  end

  test "a www domain is reported to the contacts its registration matched" do
    base = "bad-#{SecureRandom.hex(4)}.com"
    cache_lookup(base)
    domain = phishing_domain("www.#{base}")

    report_case = Report::CaseCreationService.new(domain, domain.verdict).create_case!

    assert_equal [ @registrar, @host ].sort_by(&:id), report_case.abuse_contacts.sort_by(&:id)
    assert_not report_case.requires_manual_review?
  end

  test "the hosting report waits for the registrar report" do
    base = "bad-#{SecureRandom.hex(4)}.com"
    cache_lookup(base)
    domain = phishing_domain(base)

    report_case = Report::CaseCreationService.new(domain, domain.verdict).create_case!
    hosting = report_case.submissions.find_by(abuse_contact: @host)

    assert_equal report_case.submissions.find_by(abuse_contact: @registrar), hosting.depends_on_submission
  end

  test "every submission carries the same payload, taken from the case" do
    base = "bad-#{SecureRandom.hex(4)}.com"
    cache_lookup(base)
    domain = phishing_domain(base)

    report_case = Report::CaseCreationService.new(domain, domain.verdict).create_case!
    payload = report_case.submissions.first.report_payload

    assert_equal base, payload.domain
    assert_equal report_case.case_number, payload.case_reference
    assert_equal report_case.email_address, payload.reporter_email
    assert_in_delta 0.95, payload.confidence
  end

  test "an escalated case still counts as open" do
    base = "bad-#{SecureRandom.hex(4)}.com"
    cache_lookup(base)
    domain = phishing_domain(base)
    Report::CaseCreationService.new(domain, domain.verdict).create_case!.escalate!

    assert_equal :existing_case, Report::CaseCreationService.new(domain, domain.verdict).decline_reason
  end

  test "the decline reason read after create_case! is the one it acted on" do
    base = "bad-#{SecureRandom.hex(4)}.com"
    cache_lookup(base)
    domain = phishing_domain(base)
    creator = Report::CaseCreationService.new(domain, domain.verdict)

    assert creator.create_case!
    assert_nil creator.decline_reason
  end
  # ===========================================
  # Shortened links
  # ===========================================

  def phishing_short_link(expanded_url:)
    url = Phish::Url.create!(url: "https://bit.ly/#{SecureRandom.hex(4)}", expanded_url: expanded_url)
    url.update!(verdict: Verdict.create!(classification: "phishing", confidence_score: 0.95))
    url
  end

  test "a shortened link goes to the shortener and to the destination's providers" do
    shortener = create_test_abuse_contact(name: "Bitly", contact_type: :other, hostname_patterns: [ "bit.ly" ])
    destination = "bad-#{SecureRandom.hex(4)}.com"
    cache_lookup(destination)
    url = phishing_short_link(expanded_url: "https://#{destination}/login")

    report_case = Report::CaseCreationService.new(url, url.verdict).create_case!

    assert_equal [ @registrar, @host, shortener ].sort_by(&:id), report_case.abuse_contacts.sort_by(&:id)
  end

  test "the destination's providers hear about the destination, and the shortener about its link" do
    shortener = create_test_abuse_contact(name: "Bitly", contact_type: :other, hostname_patterns: [ "bit.ly" ])
    destination = "bad-#{SecureRandom.hex(4)}.com"
    cache_lookup(destination)
    url = phishing_short_link(expanded_url: "https://#{destination}/login")

    report_case = Report::CaseCreationService.new(url, url.verdict).create_case!
    to_registrar = report_case.submissions.find_by(abuse_contact: @registrar).report_payload
    to_shortener = report_case.submissions.find_by(abuse_contact: shortener).report_payload

    assert_equal destination, to_registrar.domain
    assert_equal "https://#{destination}/login", to_registrar.url
    assert_equal url.url, to_registrar[:shortened_url]
    assert_equal "bit.ly", to_shortener.domain
    assert_equal url.url, to_shortener.url
    assert_equal "https://#{destination}/login", to_shortener[:destination_url]
  end

  test "a host found after the case opened also hears about the destination" do
    destination = "bad-#{SecureRandom.hex(4)}.com"
    cache_lookup(destination)
    url = phishing_short_link(expanded_url: "https://#{destination}/login")
    report_case = Report::CaseCreationService.new(url, url.verdict).create_case!
    origin = create_test_abuse_contact(name: "Origin Host")

    payload = report_case.add_submission!(origin, discovered_via: "Cloudflare abuse response").report_payload

    assert_equal destination, payload.domain
    assert_equal url.url, payload[:shortened_url]
    assert_equal "Cloudflare abuse response", payload[:discovered_via]
  end

  test "a shortened link reaches the seeded contact of its shortener" do
    require Rails.root.join("db/seeds/abuse_contacts")
    attrs = Seeds::AbuseContacts::CONTACTS.find { |contact| contact[:name] == "bit.ly" }
    bitly = Report::AbuseContact.create!(attrs.merge(name: "bit.ly #{SecureRandom.hex(2)}"))
    url = phishing_short_link(expanded_url: nil)

    report_case = Report::CaseCreationService.new(url, url.verdict).create_case!

    assert_includes report_case.abuse_contacts, bitly
  end

  test "a shortened link that never expanded is not reported to the shortener's own providers" do
    shortener = create_test_abuse_contact(name: "Bitly", contact_type: :other, hostname_patterns: [ "bit.ly" ])
    url = phishing_short_link(expanded_url: nil)

    report_case = Report::CaseCreationService.new(url, url.verdict).create_case!

    assert_equal [ shortener ], report_case.abuse_contacts.to_a
    assert_not_requested :any, /rdap|whois/
  end
end
