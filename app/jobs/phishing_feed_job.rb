# frozen_string_literal: true

# Posts new phishing verdicts to the Discord feed channel through our bot, as
# a digest. Other servers follow the channel to get the feed.
#
# The feed channel is an announcement channel. Discord gives a message in it
# to the following servers only after the message is crossposted (published),
# and it publishes at most about 10 messages per hour in one channel. So each
# run sends at most one message of up to 10 embeds and crossposts it, and the
# job runs every 10 minutes: at most 6 publishes per hour.
#
# Only a verdict our own vote reached with high confidence goes out. A trusted
# source (a source key) and an authoritative list (FishFish, Sinking Yachts)
# have their own feeds, and feed syncs import thousands of their entries, so
# those verdicts stay out. Each verdict is posted once: feed_posted_at is set
# when Discord created its message.
#
# Off until the discord_phishing_feed flag is on and discord.bot_token and
# discord.phishing_feed_channel_id are set in the credentials.
class PhishingFeedJob < ApplicationJob
  queue_as QUEUE_LOW_PRIORITY

  # Two runs at once could post the same verdicts twice. A run that finds
  # another run busy is dropped: the next scheduled run takes its work.
  limits_concurrency to: 1, key: name, duration: 10.minutes, on_conflict: :discard

  FLAG = :discord_phishing_feed

  # A verdict older than this is not news. This also stops the first run from
  # posting every phishing verdict there is.
  WINDOW = 1.hour

  # Discord takes at most 10 embeds in one message, with at most 6000
  # characters in all of them together.
  EMBEDS_PER_MESSAGE = 10

  COLOR = 0xfa114e
  USERNAME = "phish.directory"
  TITLES = {
    "domain" => "Phishing domain",
    "url" => "Phishing URL",
    "email" => "Phishing email",
    "phone_number" => "Phishing phone number"
  }.freeze
  # Ten embeds of this size stay well under the 6000 characters of a message.
  MAX_VALUE_LENGTH = 300
  # Discord accepts a nonce of at most 25 characters.
  NONCE_LENGTH = 25
  # Answers that mean this message itself is bad (Invalid Form Body).
  REFUSED_MESSAGE_STATUSES = [ 400, 422 ].freeze

  # Discord errors are handled below. A retry of the whole job could post a
  # message again that Discord already took.
  discard_on Faraday::Error

  def self.settings
    discord = Rails.application.credentials.discord || {}
    settings = discord.to_h.symbolize_keys.slice(:bot_token, :phishing_feed_channel_id).transform_values { |v| v.to_s.presence }
    settings if settings.size == 2 && settings.values.all?
  end

  # The verdicts that wait for a post, oldest first.
  def self.pending_verdicts
    Verdict
      .where(classification: "phishing", feed_posted_at: nil, updated_at: WINDOW.ago..)
      .high_confidence
      .where("COALESCE(verdicts.metadata ->> 'trusted_source', '') = ''")
      .where("COALESCE(verdicts.metadata ->> 'authoritative_source', '') = ''")
      .where(kept_record_sql)
      .order(:updated_at)
  end

  # A verdict without a kept record has nothing to show. It is left out in
  # SQL, so such verdicts cannot fill a message.
  def self.kept_record_sql
    Phish::Observable.kinds.values.map do |model|
      "EXISTS (SELECT 1 FROM #{model.table_name} WHERE #{model.table_name}.verdict_id = verdicts.id " \
        "AND #{model.table_name}.discarded_at IS NULL)"
    end.join(" OR ")
  end

  def perform
    return unless Flipper.enabled?(FLAG)

    settings = self.class.settings
    return if settings.nil?

    batch = feed_entries(self.class.pending_verdicts.limit(EMBEDS_PER_MESSAGE))
    return if batch.empty?

    post(DiscordBot.new(token: settings[:bot_token]), settings[:phishing_feed_channel_id], batch)
  end

  private

  # Pairs of [verdict, record].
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

  def post(bot, channel_id, batch)
    message = bot.post("/channels/#{channel_id}/messages", {
      embeds: batch.map { |verdict, record| embed(verdict, record) },
      allowed_mentions: { parse: [] },
      # A second send with the same nonce within a few minutes gets the first
      # message back, so a retried request does not post twice.
      nonce: batch.first.first.id.delete("-").first(NONCE_LENGTH),
      enforce_nonce: true
    })
    mark_posted(batch)
    crosspost(bot, channel_id, message)
  rescue DiscordBot::RateLimited => e
    Rails.logger.warn("[PhishingFeed] #{e.message}, retry after #{e.retry_after}s. The next run continues.")
  rescue DiscordBot::Error => e
    if e.maybe_sent?
      # Discord may have created the message. The next run comes after the
      # nonce stops working, so sending it again could publish it twice to
      # every following server. Losing one message is the smaller harm.
      Rails.logger.error("[PhishingFeed] #{e.message}. The message may be posted, its verdicts are not sent again.")
      mark_posted(batch)
    elsif e.status.in?(REFUSED_MESSAGE_STATUSES)
      # Discord will refuse this message again. Mark it posted, or it blocks
      # the feed until its verdicts leave the window.
      Rails.logger.error("[PhishingFeed] Discord refused a feed message, its verdicts are skipped: #{e.message}")
      mark_posted(batch)
    else
      # A wrong token, a missing permission, a wrong channel id or a server
      # error. Nothing is marked, so the verdicts go out once it is fixed.
      Rails.logger.error("[PhishingFeed] #{e.message}. The next run tries again.")
    end
  end

  def mark_posted(batch)
    Verdict.where(id: batch.map { |verdict, _| verdict.id }).update_all(feed_posted_at: Time.current)
  end

  # The message is in our channel already. A failed crosspost only means the
  # following servers do not get it, so it is logged and not sent again.
  def crosspost(bot, channel_id, message)
    message_id = message["id"] if message.is_a?(Hash)
    if message_id.blank?
      Rails.logger.error("[PhishingFeed] Discord created a feed message without an id, it was not crossposted")
      return
    end

    bot.post("/channels/#{channel_id}/messages/#{message_id}/crosspost", {})
  rescue DiscordBot::Error => e
    Rails.logger.error("[PhishingFeed] Could not crosspost feed message #{message_id}: #{e.message}")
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

  # A URL loses its user info, query string and fragment, because they can
  # hold a token or an email address. The value is defanged, so no client
  # makes it a link. A backtick would end the code span.
  def shown_value(kind, value)
    value = Phish::Url.without_secrets(value) if kind == "url"
    Defang.value(kind, value).tr("`", "'").truncate(MAX_VALUE_LENGTH)
  end

  def agreeing_sources(verdict)
    verdict.source_entries.count { |entry| entry.verdict.to_s == "phishing" }
  end
end
