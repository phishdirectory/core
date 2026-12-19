# frozen_string_literal: true

# A small client for the Discord REST API (v10), signed in as our bot.
# Only what the report intake and the phishing feed need: read threads and
# messages, send a message and crosspost it. It does not wait out a rate limit: it raises RateLimited, and the
# caller stops until its next run.
class DiscordBot
  API = "https://discord.com/api/v10"
  OPEN_TIMEOUT = 5
  READ_TIMEOUT = 10

  class Error < StandardError
    attr_reader :status

    def initialize(message, status: nil, maybe_sent: false)
      super(message)
      @status = status
      @maybe_sent = maybe_sent
    end

    # True when Discord may have done what we asked although we got no
    # usable answer: the answer timed out, or it was not JSON. Sending the
    # same message again could then post it twice.
    def maybe_sent? = @maybe_sent

    # The bot's token or its permissions are wrong. Every other call fails
    # the same way until somebody fixes the setup, so nothing is given up.
    def setup_problem? = status.in?([ 401, 403 ])
  end

  class NotFound < Error; end

  class RateLimited < Error
    attr_reader :retry_after

    def initialize(message, retry_after:)
      super(message, status: 429)
      @retry_after = retry_after
    end
  end

  def initialize(token:)
    @token = token
  end

  def get(path) = request(:get, path)

  def post(path, body) = request(:post, path, body)

  private

  def request(method, path, body = nil)
    response = connection.public_send(method, "#{API}#{path}") { |req| req.body = body if body }
    if response.success?
      # Every call here answers with a JSON object or list. Anything else
      # (an HTML error page from a proxy) is not an answer we can use.
      return response.body if response.body.is_a?(Hash) || response.body.is_a?(Array)

      raise Error.new("Discord answered #{method.upcase} #{path} without JSON", status: response.status, maybe_sent: true)
    end

    case response.status
    when 429
      retry_after = response.body.is_a?(Hash) ? response.body["retry_after"] : nil
      raise RateLimited.new("Discord rate limited #{method.upcase} #{path}",
                            retry_after: (retry_after || HttpClient.retry_after_seconds(response.headers)).to_f)
    when 404 then raise NotFound.new("Discord found nothing at #{path}", status: 404)
    else raise Error.new("Discord answered #{method.upcase} #{path} with HTTP #{response.status}", status: response.status)
    end
  rescue Faraday::TimeoutError => e
    # The request went out. Discord may have acted on it.
    raise Error.new("Discord did not answer in time: #{e.message}", maybe_sent: true)
  rescue Faraday::Error => e
    raise Error, "Could not reach Discord: #{e.message}"
  end

  def connection
    @connection ||= Faraday.new do |conn|
      HttpClient.configure(conn, timeout: READ_TIMEOUT, open_timeout: OPEN_TIMEOUT, accept: "application/json")
      # Discord asks bots to send this User-Agent and may refuse others.
      conn.headers["User-Agent"] = "DiscordBot (https://phish.directory, #{PhishDirectory::VERSION})"
      conn.headers["Authorization"] = "Bot #{@token}"
      conn.request :json
      conn.response :json, content_type: /\bjson\b/
      conn.adapter Faraday.default_adapter
    end
  end
end
