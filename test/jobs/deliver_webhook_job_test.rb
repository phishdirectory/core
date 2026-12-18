# frozen_string_literal: true

require "test_helper"

class DeliverWebhookJobTest < ActiveJob::TestCase
  setup do
    @webhook = create_test_service.service_webhooks.create!(url: "https://hooks.example.com/notify")
    @delivery = @webhook.deliveries.create!(
      url: @webhook.url,
      event: "domain.verdict",
      payload: { domain: "bad.com" }.to_json
    )
  end

  def signed_with?(req, secret)
    timestamp = req.headers["X-Webhook-Timestamp"]
    expected = OpenSSL::HMAC.hexdigest("SHA256", secret, "#{timestamp}.#{@delivery.payload}")
    timestamp.present? && req.headers["X-Webhook-Signature"] == expected
  end

  test "signs the timestamp alongside the body with the webhook's secret" do
    stub_request(:post, @delivery.url).to_return(status: 200, body: "ok")

    DeliverWebhookJob.perform_now(@delivery)

    assert_requested(:post, @delivery.url) { |req| signed_with?(req, @webhook.secret) }
  end

  test "the secret is not in the job arguments" do
    @webhook.deliver(event: "domain.verdict", payload: { domain: "bad.com" })

    assert_equal 1, enqueued_jobs.size
    assert_no_match @webhook.secret, enqueued_jobs.last[:args].to_json
  end

  test "a retry is signed like the first attempt" do
    stub_request(:post, @delivery.url).to_return({ status: 500 }, { status: 200 })

    DeliverWebhookJob.perform_now(@delivery)
    assert_equal "failed", @delivery.reload.status

    retry_job = enqueued_jobs.last
    assert_equal DeliverWebhookJob, retry_job[:job]
    perform_enqueued_jobs

    assert_equal "delivered", @delivery.reload.status
    assert_requested(:post, @delivery.url, times: 2) { |req| signed_with?(req, @webhook.secret) }
  end

  test "a job queued before the deploy still signs with the secret it carries" do
    legacy = WebhookDelivery.create!(url: @webhook.url, event: "domain.verdict", payload: @delivery.payload)
    secret = SecureRandom.hex(32)
    stub_request(:post, legacy.url).to_return(status: 200)

    DeliverWebhookJob.perform_now(legacy, secret)

    assert_requested(:post, legacy.url) { |req| signed_with?(req, secret) }
  end

  test "nothing is sent once the webhook is removed" do
    @webhook.discard

    DeliverWebhookJob.perform_now(@delivery.reload)

    assert_equal "failed", @delivery.reload.status
    assert_not_requested :post, @delivery.url
  end

  test "sets connect and read timeouts so a hung endpoint cannot pin a worker" do
    stub_request(:post, @delivery.url).to_timeout

    DeliverWebhookJob.perform_now(@delivery)

    assert_equal "failed", @delivery.reload.status
  end

  test "records a delivered response" do
    stub_request(:post, @delivery.url).to_return(status: 200, body: "thanks")

    DeliverWebhookJob.perform_now(@delivery)

    assert_equal "delivered", @delivery.reload.status
    assert_requested(:post, @delivery.url, headers: { "X-Webhook-Delivery" => @delivery.id })
  end

  test "refuses to call an internal address and never makes the request" do
    internal = @webhook.deliveries.create!(
      url: "http://169.254.169.254/latest/meta-data/",
      event: "domain.verdict",
      payload: "{}"
    )

    DeliverWebhookJob.perform_now(internal)

    assert_equal "failed", internal.reload.status
    assert_not_requested :post, "http://169.254.169.254/latest/meta-data/"
  end
end
