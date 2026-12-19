# frozen_string_literal: true

require "test_helper"

class Review::QueueTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user(access_level: :trusted)
    @queue = Review::Queue.new(@user)
  end

  def pending(model, value, created_at: Time.current)
    record = model.create!(model.observed_attribute => value, created_at: created_at)
    record.update!(verdict: Verdict.create!(classification: "phishing", confidence_score: 0.9))
    record
  end

  def classify(record, user = @user)
    record.add_classification!(user: user, category: Scam.taxonomy_for_select.first[:value])
  end

  test "next_item gives domains before URLs" do
    url = pending(Phish::Url, "https://next-#{SecureRandom.hex(3)}.example/a", created_at: 2.days.ago)
    domain = pending(Phish::Domain, "next-#{SecureRandom.hex(3)}.com")

    assert_equal domain, @queue.next_item
    classify(domain)
    assert_equal url, @queue.next_item
  end

  test "next_item is nil when nothing waits" do
    assert_nil @queue.next_item
  end

  test "items leaves out what this person classified, oldest first, up to the limit" do
    old = pending(Phish::Domain, "old-#{SecureRandom.hex(3)}.com", created_at: 3.days.ago)
    url = pending(Phish::Url, "https://mid-#{SecureRandom.hex(3)}.example/a", created_at: 2.days.ago)
    done = pending(Phish::Domain, "done-#{SecureRandom.hex(3)}.com", created_at: 1.day.ago)
    classify(done)

    assert_equal [ old, url ], @queue.items(limit: 10)
    assert_equal [ old ], @queue.items(limit: 1)
  end

  test "stats counts what waits and what this person did" do
    pending(Phish::Domain, "stat-#{SecureRandom.hex(3)}.com")
    pending(Phish::Url, "https://stat-#{SecureRandom.hex(3)}.example/a")
    # A classification sets the consensus category, so the item leaves the count.
    classify(pending(Phish::Url, "https://done-#{SecureRandom.hex(3)}.example/a"))

    stats = @queue.stats

    assert_equal 1, stats[:total_domains_pending]
    assert_equal 1, stats[:total_urls_pending]
    assert_equal 1, stats[:my_classifications_today]
    assert_equal 1, stats[:my_total_classifications]
  end

  test "count is the number of items that wait for this person" do
    pending(Phish::Domain, "count-#{SecureRandom.hex(3)}.com")
    pending(Phish::Url, "https://count-#{SecureRandom.hex(3)}.example/a")
    assert_equal 2, @queue.count

    Scam::Skip.record!(user: @user, classifiable: Phish::Domain.last)
    assert_equal 2, @queue.count, "a skipped item still waits"

    classify(Phish::Domain.last)
    assert_equal 1, @queue.count
  end

  test "find_item maps the dom_ and url_ prefixes to the model" do
    domain = pending(Phish::Domain, "find-#{SecureRandom.hex(3)}.com")
    url = pending(Phish::Url, "https://find-#{SecureRandom.hex(3)}.example/a")

    assert_equal domain, Review::Queue.find_item(domain.public_id)
    assert_equal url, Review::Queue.find_item(url.public_id)
  end

  test "find_item raises RecordNotFound for any other prefix or an unknown id" do
    email = Phish::Email.create!(email: "x#{SecureRandom.hex(3)}@example.com")

    [ email.public_id, "rpc_abc", "dom_doesnotexist", "", nil ].each do |id|
      assert_raises(ActiveRecord::RecordNotFound, "#{id.inspect} was found") { Review::Queue.find_item(id) }
    end
  end

  test "items clamps a limit that is not a sensible number" do
    pending(Phish::Domain, "clamp-#{SecureRandom.hex(3)}.com")

    assert_equal 1, @queue.items(limit: -1).size
    assert_equal 1, @queue.items(limit: nil).size
    assert_equal 1, @queue.items(limit: 0).size
    assert_equal 1, @queue.items(limit: 10_000_000).size
  end
end
