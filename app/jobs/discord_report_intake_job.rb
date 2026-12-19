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

  # Two runs at once could take the same post or send a reply twice. A run
  # that finds another run busy is dropped: the next scheduled run continues.
  limits_concurrency to: 1, key: name, duration: 10.minutes, on_conflict: :discard

  FLAG = :discord_report_intake
  SOURCE = "discord"

  POSTS_PER_RUN = 5
  REPLIES_PER_RUN = 5
  # Posts that wait for a reply and are looked at in one run. Posts whose
  # checks are not done are passed over, so this is more than REPLIES_PER_RUN.
  AWAITING_PER_RUN = 50
  # After this, a post gets its reply even when a check is not done.
  MAX_WAIT = 15.minutes
  # A post older than this is not answered. When the flag goes on, the
  # backlog of old posts is recorded as ignored.
  MAX_POST_AGE = 24.hours
  # Posts of one author that are checked in an hour. The rest are ignored.
  POSTS_PER_AUTHOR_PER_HOUR = 3
  MAX_SHOWN_LENGTH = 200
  # Discord takes 2000 characters in a message. This leaves room.
  MAX_REPLY_LENGTH = 1900
  # Discord accepts a nonce of at most 25 characters.
  NONCE_LENGTH = 25
  # Discord snowflakes count milliseconds from the start of 2015.
  DISCORD_EPOCH_MS = 1_420_070_400_000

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

  # The time Discord created the object with this snowflake id.
  def self.snowflake_time(id)
    Time.zone.at(((id.to_i >> 22) + DISCORD_EPOCH_MS) / 1000.0)
  end

  def perform
    return unless Flipper.enabled?(FLAG)

    @settings = self.class.settings
    return if @settings.nil?

    @bot = DiscordBot.new(token: @settings[:bot_token])

    # A failure while taking posts must not stop the replies that are owed.
    begin
      take_new_posts
    rescue DiscordBot::Error => e
      log_error(e)
    end

    send_replies
  rescue DiscordBot::Error => e
    log_error(e)
  end

  private

  def log_error(error)
    if error.is_a?(DiscordBot::RateLimited)
      Rails.logger.warn("[DiscordReportIntake] #{error.message}, retry after #{error.retry_after}s. The next run continues.")
    else
      Rails.logger.error("[DiscordReportIntake] #{error.message}")
    end
  end

  def take_new_posts
    threads = @bot.get("/guilds/#{@settings[:guild_id]}/threads/active").fetch("threads", [])
    threads = threads.select { |thread| thread["parent_id"].to_s == @settings[:report_channel_id].to_s }

    known = Report::Intake.where(source: SOURCE, external_id: threads.map { |thread| thread["id"].to_s }).pluck(:external_id)
    fresh, old = threads
      .reject { |thread| known.include?(thread["id"].to_s) }
      .sort_by { |thread| thread["id"].to_i }
      .partition { |thread| self.class.snowflake_time(thread["id"]) >= MAX_POST_AGE.ago }

    # Old posts and posts over an author's limit cost no Discord call, so
    # they do not use the run's slots. A backlog or one busy author cannot
    # hold up the posts of everybody else.
    old.each { |thread| ignore_post(thread, "it is older than #{MAX_POST_AGE.inspect}") }

    taken = 0
    fresh.each do |thread|
      break if taken >= POSTS_PER_RUN

      if author_over_limit?(thread["owner_id"])
        ignore_post(thread, "author #{thread["owner_id"]} sent more than #{POSTS_PER_AUTHOR_PER_HOUR} posts in an hour")
        next
      end

      take_post(thread)
      taken += 1
    end
  end

  def ignore_post(thread, reason)
    Rails.logger.info("[DiscordReportIntake] Ignoring post #{thread["id"]}: #{reason}")
    owner = thread["owner_id"].presence
    record(thread, owner && { "author" => { "id" => owner.to_s } }, status: "ignored")
  end

  # The first message of a forum post has the id of the post's thread.
  # A rate limit stops the run of posts. Any other Discord error only skips
  # this post.
  def take_post(thread)
    thread_id = thread["id"].to_s

    if self.class.snowflake_time(thread_id) < MAX_POST_AGE.ago
      Rails.logger.info("[DiscordReportIntake] Ignoring post #{thread_id}: it is older than #{MAX_POST_AGE.inspect}")
      return record(thread, nil, status: "ignored")
    end

    message = @bot.get("/channels/#{thread_id}/messages/#{thread_id}")
    author = message["author"] || {}

    return record(thread, message, status: "ignored") if author["bot"]

    if author_over_limit?(author["id"])
      Rails.logger.info("[DiscordReportIntake] Ignoring post #{thread_id}: author #{author["id"]} sent more than " \
                        "#{POSTS_PER_AUTHOR_PER_HOUR} posts in an hour")
      return record(thread, message, status: "ignored")
    end

    text = [ thread["name"], message["content"] ].compact.join("\n")
    observables = Report::ObservableExtractor.call(text)
    intake = record(thread, message, status: observables.any? ? "checking" : "empty", body: text, observables: observables)
    return unless intake

    observables.each { |entry| observe(thread_id, entry) }
  rescue DiscordBot::NotFound
    record(thread, nil, status: "ignored")
  rescue DiscordBot::RateLimited
    raise
  rescue DiscordBot::Error => e
    # A wrong token or a missing permission fails every post the same way.
    # Stop and record nothing, so the posts are read once it is fixed. A post
    # that stays unreadable is ignored when it is older than MAX_POST_AGE.
    raise if e.setup_problem?

    Rails.logger.error("[DiscordReportIntake] Could not read post #{thread_id}, the next run tries again: #{e.message}")
  end

  def author_over_limit?(author_id)
    return false if author_id.blank?

    Report::Intake
      .where(source: SOURCE, author_id: author_id.to_s, created_at: 1.hour.ago..)
      .where.not(status: "ignored")
      .count >= POSTS_PER_AUTHOR_PER_HOUR
  end

  # One value that fails to go in must not stop the others.
  def observe(thread_id, entry)
    Phish::Observable.kind(entry["kind"]).observe(entry["value"])
  rescue StandardError => e
    Rails.logger.error("[DiscordReportIntake] Could not check a #{entry["kind"]} from post #{thread_id}: #{e.class}: #{e.message}")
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

  # A post whose last reply failed for a reason that can pass goes behind
  # the posts that were not tried yet.
  def send_replies
    sent = 0
    Report::Intake.where(source: SOURCE).awaiting_reply
      .order(Arel.sql("reply_attempted_at ASC NULLS FIRST"), :created_at)
      .limit(AWAITING_PER_RUN)
      .each do |intake|
        break if sent >= REPLIES_PER_RUN

        records = intake.records
        next unless intake.status == "empty" || records.none?(&:stale?) || intake.created_at <= MAX_WAIT.ago

        reply(intake, records)
        sent += 1
      end
  end

  def reply(intake, records)
    @bot.post("/channels/#{intake.external_id}/messages", {
      content: reply_text(intake, records),
      allowed_mentions: { parse: [] },
      # A second send with the same nonce within a few minutes gets the first
      # message back, so a retried request does not reply twice.
      nonce: intake.id.delete("-").first(NONCE_LENGTH),
      enforce_nonce: true
    })
    intake.update!(replied_at: Time.current, status: intake.status == "empty" ? "empty" : "answered")
  rescue DiscordBot::RateLimited
    raise
  rescue DiscordBot::Error => e
    # A wrong token stops the run: every reply would fail the same way.
    raise if e.status == 401

    if e.status == 403 && intake.created_at > MAX_POST_AGE.ago
      # A missing permission, or a post closed to the bot. The reply is
      # tried again behind the others, so it goes out once the permission is
      # fixed. After MAX_POST_AGE it is given up.
      Rails.logger.error("[DiscordReportIntake] Could not reply in thread #{intake.external_id}, the next run tries again: #{e.message}")
      intake.update!(reply_attempted_at: Time.current)
    elsif e.maybe_sent? || e.status.to_i.between?(400, 499)
      # Discord may have posted the reply (no usable answer), or it will
      # refuse it again (the post is gone, closed to us or the request is
      # bad). Either way it is not sent again.
      Rails.logger.error("[DiscordReportIntake] Could not reply in thread #{intake.external_id}, giving up: #{e.message}")
      intake.update!(replied_at: Time.current)
    else
      Rails.logger.error("[DiscordReportIntake] Could not reply in thread #{intake.external_id}, the next run tries again: #{e.message}")
      intake.update!(reply_attempted_at: Time.current)
    end
  end

  def reply_text(intake, records)
    if intake.status == "empty"
      return "I found no URL, domain, email address or phone number in E.164 format (+14155551234) in this post, " \
             "so I checked nothing."
    end

    if records.empty?
      return "I found values in this post, but I could not check them."
    end

    fit("**phish.directory checked this post**", records.map { |record| reply_line(record) })
  end

  # Drops lines from the end until the reply fits in one Discord message, and
  # says how many it dropped.
  def fit(header, lines)
    shown = lines.dup
    loop do
      hidden = lines.size - shown.size
      text = [ header, *shown, ("and #{hidden} more" if hidden.positive?) ].compact.join("\n")
      return text if text.length <= MAX_REPLY_LENGTH || shown.empty?

      shown.pop
    end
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
