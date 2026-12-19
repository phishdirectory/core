# frozen_string_literal: true

require "test_helper"

class Phish::ClefServiceTest < ActiveSupport::TestCase
  class TestableClefService < Phish::ClefService
    private

    def credentials = { api_token: "test_token", account_id: "acct123" }
  end

  class ClefWithoutAccount < Phish::ClefService
    private

    def credentials = { api_token: "test_token" }
  end

  URL = "https://api.cloudflare.com/client/v4/accounts/acct123/ai/run/@cf/cloudflare/clef-2"
  QUESTIONS = { in_scope: { type: "noul", instructions: "Is it?" } }.freeze

  setup { Rails.cache.clear }

  def ask(service = TestableClefService.new)
    service.ask(state: "URL: https://evil.test", questions: QUESTIONS)
  end

  def stub_clef(body, status: 200)
    stub_request(:post, URL).to_return(status: status, body: body.to_json, headers: { "Content-Type" => "application/json" })
  end

  test "ask sends the model, the state and the questions with the account token" do
    request = stub_request(:post, URL)
      .with(
        headers: { "Authorization" => "Bearer test_token" },
        body: { model: "clef-2", state: "URL: https://evil.test", questions: { in_scope: { type: "noul", instructions: "Is it?" } } }
      )
      .to_return(status: 200, body: { success: true, result: { answers: { in_scope: { noul: 0.9 } } } }.to_json,
                 headers: { "Content-Type" => "application/json" })

    ask

    assert_requested request
  end

  test "ask returns the answers the REST API wraps in result" do
    stub_clef({ success: true, result: { model: "clef-2", answers: { in_scope: { noul: 0.93 } } } })

    assert_equal({ "in_scope" => { "noul" => 0.93 } }, ask)
  end

  test "ask returns answers that are not wrapped" do
    stub_clef({ model: "clef-2", answers: { in_scope: { noul: 0.1 } } })

    assert_equal({ "in_scope" => { "noul" => 0.1 } }, ask)
  end

  test "ask fails when the response has no answers" do
    stub_clef({ success: true, result: { response: "text" } })

    error = assert_raises(Phish::BaseService::ServiceError) { ask }
    assert_includes error.message, "result.response"
  end

  test "ask fails as an authentication error when the token may not run Workers AI" do
    stub_clef({ success: false, errors: [ { code: 10000, message: "Authentication error" } ] }, status: 401)

    assert_raises(Phish::BaseService::AuthenticationError) { ask }
  end

  test "ask fails without a request when the account id is missing" do
    assert_raises(Phish::BaseService::AuthenticationError) { ask(ClefWithoutAccount.new) }
    assert_not_requested :post, /api\.cloudflare\.com/
  end

  test "it is not a vendor in the service factory" do
    assert_not_includes Phish::ServiceFactory::SERVICES.values, "Phish::ClefService"
  end
end
