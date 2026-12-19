# frozen_string_literal: true

# Reads new posts in the Discord #report forum, checks the values in them and
# replies in each post with the verdicts.
#
# A post never opens a case by itself. Its URLs, domains, emails and phone
# numbers go through the normal check, the same as an API lookup, and a
# phishing verdict opens a case through after_phishing_verdict.
#
# Each run first takes a few new posts and queues their checks. It then
# replies in the posts whose checks are done, or that waited MAX_WAIT, with
# what is known. Each post gets one reply. The bot does not change tags:
# moderators do that.
#
# Off until the discord_report_intake flag is on and discord.bot_token,
# discord.guild_id and discord.report_channel_id are set in the credentials.
class DiscordReportIntakeJob < ApplicationJob
  queue_as QUEUE_LOW_PRIORITY

  FLAG = :discord_report_intake
  SOURCE = "discord"

  POSTS_PER_RUN = 5
  REPLIES_PER_RUN = 5
  # After this, a post gets its reply even when a check is not done.
  MAX_WAIT = 15.minutes
  MAX_SHOWN_LENGTH = 200

  KIND_NAMES = {
    "domain" => "domain",
    "url" => "URL",
    "email" => "email",
    "phone_number" => "phone number"
  }.freeze

  # Discord errors are handled below. A retry of the whole job could send a
  # reply again.
  discard_on Faraday::Error

  def self.settings
    discord = Rails.application.credentials.discord || {}
    settings = discord.to_h.symbolize_keys.slice(:bot_token, :guild_id, :report_channel_id).transform_values { |v| v.to_s.presence }
    settings if settings.size == 3 && settings.values.all?
  end

  def perform
    return unless Flipper.enabled?(FLAG)

    @settings = self.class.settings
    return if @settings.nil?

    @bot = DiscordBot.new(token: @settings[:bot_token])
    take_new_posts
    send_replies
  rescue DiscordBot::RateLimited => e
    Rails.logger.warn("[DiscordReportIntake] #{e.message}, retry after #{e.retry_after}s. The next run continues.")
  rescue DiscordBot::Error => e
    Rails.logger.error("[DiscordReportIntake] #{e.message}")
  end

  private

  def take_new_posts
    threads = @bot.get("/guilds/#{@settings[:guild_id]}/threads/active").fetch("threads", [])
    threads = threads.select { |thread| thread["parent_id"].to_s == @settings[:report_channel_id].to_s }

    known = Report::Intake.where(source: SOURCE, external_id: threads.map { |thread| thread["id"].to_s }).pluck(:external_id)
    threads
      .reject { |thread| known.include?(thread["id"].to_s) }
      .sort_by { |thread| thread["id"].to_i }
      .first(POSTS_PER_RUN)
      .each { |thread| take_post(thread) }
  end

  # The first message of a forum post has the id of the post's thread.
  def take_post(thread)
    thread_id = thread["id"].to_s
    message = @bot.get("/channels/#{thread_id}/messages/#{thread_id}")
    author = message["author"] || {}

    if author["bot"]
      return record(thread, message, status: "ignored")
    end

    text = [ thread["name"], message["content"] ].compact.join("\n")
    observables = Report::ObservableExtractor.call(text)
    intake = record(thread, message, status: observables.any? ? "checking" : "empty", body: text, observables: observables)
    return unless intake

    observables.each do |entry|
      Phish::Observable.kind(entry["kind"]).observe(entry["value"])
    end
  rescue DiscordBot::NotFound
    record(thread, nil, status: "ignored")
  end

  # Returns nil when another run recorded the post first.
  def record(thread, message, status:, body: nil, observables: [])
    author = message&.dig("author") || {}
    Report::Intake.create!(
      source: SOURCE,
      external_id: thread["id"].to_s,
      message_id: message&.dig("id"),
      author_id: author["id"],
      author_name: author["username"].to_s.truncate(100).presence,
      body: body,
      observables: observables,
      status: status
    )
  rescue ActiveRecord::RecordNotUnique, ActiveRecord::RecordInvalid
    nil
  end

  def send_replies
    Report::Intake.where(source: SOURCE).awaiting_reply.order(:created_at).limit(REPLIES_PER_RUN).each do |intake|
      records = intake.records
      next unless intake.status == "empty" || records.none?(&:stale?) || intake.created_at <= MAX_WAIT.ago

      reply(intake, records)
    end
  end

  def reply(intake, records)
    @bot.post("/channels/#{intake.external_id}/messages", { content: reply_text(intake, records), allowed_mentions: { parse: [] } })
    intake.update!(replied_at: Time.current, status: intake.status == "empty" ? "empty" : "answered")
  rescue DiscordBot::RateLimited
    raise
  rescue DiscordBot::Error => e
    Rails.logger.error("[DiscordReportIntake] Could not reply in thread #{intake.external_id}: #{e.message}")
    # A post that is gone or closed to us does not get a reply on the next
    # run either, so it is not tried again.
    intake.update!(replied_at: Time.current) if e.status.in?([ 403, 404 ])
  end

  def reply_text(intake, records)
    if intake.status == "empty"
      return "I found no URL, domain, email address or phone number in E.164 format (+14155551234) in this post, " \
             "so I checked nothing."
    end

    lines = records.map { |record| reply_line(record) }
    [ "**phish.directory checked this post**", *lines ].join("\n")
  end

  def reply_line(record)
    kind = record.class.kind
    shown = Defang.value(kind, record.observed_value).tr("`", "'").truncate(MAX_SHOWN_LENGTH)
    "- `#{shown}` (#{KIND_NAMES.fetch(kind)}): #{verdict_text(record)}"
  end

  def verdict_text(record)
    return "still being checked" if record.stale?

    classification = record.classification || "unknown"
    return classification if record.confidence_score.nil? || classification == "unknown"

    "**#{classification}**, #{(record.confidence_score * 100).round}% confidence"
  end
end
