# frozen_string_literal: true

require "test_helper"

class SentryEventScrubberTest < ActiveSupport::TestCase
  setup do
    @token = Report::Case.generate_public_token
    @path = "/case/#{@token}"
  end

  def event_for(klass, **options)
    event = klass.new(configuration: Sentry::Configuration.new, **options)
    event.rack_env = Rack::MockRequest.env_for("https://phish.directory#{@path}", "HTTP_REFERER" => "https://phish.directory#{@path}")
    event.breadcrumbs = Sentry::BreadcrumbBuffer.new
    event.breadcrumbs.record(Sentry::Breadcrumb.new(message: "GET #{@path}", data: { "path" => @path }))
    event
  end

  def assert_scrubbed(event)
    assert_includes event.to_h.to_json, @token, "the event starts out holding the token"
    SentryEventScrubber.call(event)

    assert_not_includes event.to_h.to_json, @token
    assert_equal "https://phish.directory/case/[FILTERED]", event.request.url
  end

  test "an error event loses the token from the url, headers, transaction and breadcrumbs" do
    event = event_for(Sentry::ErrorEvent)
    event.transaction = "GET #{@path}"

    assert_scrubbed(event)
    assert_equal "GET /case/[FILTERED]", event.transaction
  end

  test "a transaction event loses the token from its span data" do
    transaction = Sentry::Transaction.new(name: "PublicCasesController#show")
    span = transaction.start_child(op: "view.process_action.action_controller")
    span.set_data(:path, @path)
    span.finish
    transaction.instance_variable_set(:@timestamp, Time.now.to_f)
    event = event_for(Sentry::TransactionEvent, transaction: transaction)

    assert_includes event.spans.to_json, @token, "the span starts out holding the token"
    SentryEventScrubber.call(event)

    assert_not_includes event.to_h.to_json, @token
  end

  test "a transaction event loses the token too" do
    assert_scrubbed(event_for(Sentry::TransactionEvent, transaction: Sentry::Transaction.new(name: "GET #{@path}")))
  end
end
