# frozen_string_literal: true

# Takes the public case tokens out of an event before it is sent to Sentry.
# The token is the only credential for a public case page, and it is in the
# request URL, the transaction name and the breadcrumbs of every request.
module SentryEventScrubber
  FILTERED = '\\1[FILTERED]'

  def self.call(event)
    if (request = event.request)
      request.url = scrub(request.url)
      request.headers = scrub(request.headers)
    end
    event.transaction = scrub(event.transaction)
    # Rails puts the request path in the data of a transaction's spans.
    event.spans = scrub(event.spans) if event.respond_to?(:spans)
    event.contexts = scrub(event.contexts)
    event.breadcrumbs&.each do |crumb|
      crumb.message = scrub(crumb.message)
      crumb.data = scrub(crumb.data)
    end
    event
  end

  def self.scrub(value)
    case value
    when String then value.gsub(Report::Case::PUBLIC_PATH, FILTERED)
    when Hash then value.transform_values { |item| scrub(item) }
    when Array then value.map { |item| scrub(item) }
    else value
    end
  end
end
