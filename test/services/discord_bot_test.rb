# frozen_string_literal: true

require "test_helper"

class DiscordBotTest < ActiveSupport::TestCase
  URL = "#{DiscordBot::API}/channels/1/messages".freeze

  setup do
    @bot = DiscordBot.new(token: "test-bot-token")
  end

  test "returns the parsed body of a JSON answer" do
    stub_request(:post, URL).with(headers: { "Authorization" => "Bot test-bot-token" })
      .to_return(status: 200, body: { id: "9" }.to_json, headers: { "Content-Type" => "application/json" })

    assert_equal({ "id" => "9" }, @bot.post("/channels/1/messages", { content: "hi" }))
  end

  test "a success without a JSON object or list is an error" do
    stub_request(:get, URL).to_return(status: 200, body: "<html>gateway</html>", headers: { "Content-Type" => "text/html" })

    error = assert_raises(DiscordBot::Error) { @bot.get("/channels/1/messages") }
    assert_equal 200, error.status
  end

  test "a rate limit raises RateLimited with the wait" do
    stub_request(:get, URL).to_return(status: 429, body: { retry_after: 1.5 }.to_json,
                                      headers: { "Content-Type" => "application/json" })

    error = assert_raises(DiscordBot::RateLimited) { @bot.get("/channels/1/messages") }
    assert_in_delta 1.5, error.retry_after
  end

  test "other failures raise an error with the status" do
    stub_request(:get, URL).to_return(status: 403, body: "{}")

    assert_equal 403, assert_raises(DiscordBot::Error) { @bot.get("/channels/1/messages") }.status
  end

  test "a connection failure raises an error without a status" do
    stub_request(:get, URL).to_timeout

    assert_nil assert_raises(DiscordBot::Error) { @bot.get("/channels/1/messages") }.status
  end
end
