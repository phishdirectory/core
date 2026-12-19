# frozen_string_literal: true

# Posts new phishing verdicts to a Discord channel through a webhook, as a
# digest. Other servers can follow the channel to get the feed.
#
# Only a verdict our own checks reached with high confidence goes out. A
# trusted source (FishFish, Sinking Yachts and others) imports thousands of
# verdicts and has its own feed, so its verdicts stay out. Each verdict is
# posted once: feed_posted_at is set when Discord accepted its message.
#
# Off until the discord_phishing_feed flag is on and
# discord.phishing_feed_webhook_url is set in the credentials.
class PhishingFeedJob < ApplicationJob
  queue_as QUEUE_LOW_PRIORITY

  FLAG = :discord_phishing_feed

  # A verdict older than this is not news. This also stops the first run from
  # posting every phishing verdict there is.
  WINDOW = 1.hour

  # Discord takes at most 10 embeds in one message.
  EMBEDS_PER_MESSAGE = 10
  MESSAGES_PER_RUN = 3

  COLOR = 0xfa114e
  USERNAME = "phish.directory"
  TITLES = {
    "domain" => "Phishing domain",
    "url" => "Phishing URL",
    "email" => "Phishing email",
    "phone_number" => "Phishing phone number"
  }.freeze
  # Embed descriptions take at most 4096 characters.
  MAX_VALUE_LENGTH = 1000

  OPEN_TIMEOUT = 5
  READ_TIMEOUT = 10

  # Faraday errors are handled per message below. A retry of the whole job
  # could post a message again that Discord already took.
  discard_on Faraday::Error

  def self.webhook_url = Rails.application.credentials.dig(:discord, :phishing_feed_webhook_url).presence

  # The verdicts that wait for a post, oldest first.
  def self.pending_verdicts
    Verdict
      .where(classification: "phishing", feed_posted_at: nil, updated_at: WINDOW.ago..)
      .high_confidence
      .where("verdicts.metadata IS NULL OR COALESCE(verdicts.metadata ->> 'trusted_source', '') = ''")
      .order(:updated_at)
  end

  def perform
    return unless Flipper.enabled?(FLAG)

    url = self.class.webhook_url
    return if url.nil?

    entries = feed_entries(self.class.pending_verdicts.limit(EMBEDS_PER_MESSAGE * MESSAGES_PER_RUN))
    entries.each_slice(EMBEDS_PER_MESSAGE) do |batch|
      break unless post(url, batch)
    end
  end

  private

  # Pairs of [verdict, record]. A verdict without a kept record has nothing
  # to show.
  def feed_entries(verdicts)
    verdicts
      .includes(:phish_domains, :phish_urls, :phish_emails, :phish_phone_numbers)
      .filter_map do |verdict|
        record = record_for(verdict)
        [ verdict, record ] if record
      end
  end

  def record_for(verdict)
    [ verdict.phish_domains, verdict.phish_urls, verdict.phish_emails, verdict.phish_phone_numbers ]
      .lazy.flat_map(&:to_a).find(&:kept?)
  end

  # Returns false when the run must stop: Discord rate limited us or could
  # not be reached. The next run takes the rest.
  def post(url, batch)
    response = connection.post(url) do |req|
      req.body = {
        username: USERNAME,
        allowed_mentions: { parse: [] },
        embeds: batch.map { |verdict, record| embed(verdict, record) }
      }
    end

    if response.success?
      Verdict.where(id: batch.map { |verdict, _| verdict.id }).update_all(feed_posted_at: Time.current)
      true
    elsif response.status == 429
      Rails.logger.warn("[PhishingFeed] Discord rate limited the feed, the next run continues")
      false
    else
      Rails.logger.error("[PhishingFeed] Discord refused a feed message: HTTP #{response.status} #{response.body.to_s.truncate(500)}")
      true
    end
  rescue Faraday::Error => e
    Rails.logger.error("[PhishingFeed] Could not reach Discord: #{e.message}")
    false
  end

  def embed(verdict, record)
    kind = record.class.kind
    {
      title: TITLES.fetch(kind),
      description: "`#{shown_value(kind, record.observed_value)}`",
      color: COLOR,
      fields: [
        { name: "Confidence", value: "#{(verdict.confidence_score * 100).round}%", inline: true },
        { name: "Sources agreed", value: agreeing_sources(verdict).to_s, inline: true }
      ],
      timestamp: verdict.updated_at.iso8601,
      footer: { text: USERNAME }
    }
  end

  # Defanged, so no client makes it a link. A backtick would end the code span.
  def shown_value(kind, value)
    Defang.value(kind, value).tr("`", "'").truncate(MAX_VALUE_LENGTH)
  end

  def agreeing_sources(verdict)
    verdict.source_entries.count { |entry| entry.verdict.to_s == "phishing" }
  end

  def connection
    @connection ||= Faraday.new do |conn|
      HttpClient.configure(conn, timeout: READ_TIMEOUT, open_timeout: OPEN_TIMEOUT, accept: "application/json")
      conn.request :json
      conn.adapter Faraday.default_adapter
    end
  end
end
