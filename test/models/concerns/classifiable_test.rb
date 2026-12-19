# frozen_string_literal: true

require "test_helper"

class ClassifiableTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user(access_level: :trusted)
  end

  def domain_with(classification)
    domain = Phish::Domain.create!(domain: "item-#{SecureRandom.hex(4)}.com")
    domain.update!(verdict: Verdict.create!(classification: classification, confidence_score: 0.9))
    domain
  end

  def category
    Scam.taxonomy_for_select.first[:value]
  end

  test "a dangerous item that nobody classified has no classification refusal" do
    assert_nil domain_with("phishing").classification_refusal_for(@user)
    assert_nil domain_with("suspicious").classification_refusal_for(@user)
  end

  test "an item that this person classified is refused" do
    domain = domain_with("phishing")
    domain.add_classification!(user: @user, category: category)

    assert_equal :already_classified, domain.classification_refusal_for(@user)
    assert_nil domain.classification_refusal_for(create_test_user(access_level: :trusted))
  end

  test "an item that is not phishing or suspicious is refused" do
    assert_equal :not_classifiable, domain_with("clean").classification_refusal_for(@user)
  end

  test "an item that was marked clean is refused" do
    domain = domain_with("suspicious")
    domain.mark_as_clean!(user: @user)

    assert_equal :marked_clean, domain.classification_refusal_for(@user)
  end

  test "add_classification! raises with the message of the refusal" do
    domain = domain_with("clean")

    error = assert_raises(ArgumentError) { domain.add_classification!(user: @user, category: category) }
    assert_equal Classifiable::REFUSAL_MESSAGES[:not_classifiable], error.message
  end

  test "add_classification! on a stale copy of an item marked clean is refused" do
    domain = domain_with("suspicious")
    stale = Phish::Domain.find(domain.id)
    domain.mark_as_clean!(user: @user)

    error = assert_raises(ArgumentError) do
      stale.add_classification!(user: create_test_user(access_level: :trusted), category: category)
    end
    assert_equal Classifiable::REFUSAL_MESSAGES[:marked_clean], error.message
    assert_equal 0, domain.scam_classifications.count
  end

  test "add_classification! on a stale copy refuses a second classification by the same person" do
    domain = domain_with("phishing")
    stale = Phish::Domain.find(domain.id)
    domain.add_classification!(user: @user, category: category)

    assert_raises(ArgumentError) { stale.add_classification!(user: @user, category: category) }
    assert_equal 1, domain.scam_classifications.count
  end

  test "a suspicious item that is not marked clean has no clean-mark refusal" do
    assert_nil domain_with("suspicious").mark_clean_refusal
  end

  test "an item that is not suspicious cannot be marked clean" do
    assert_equal :not_suspicious, domain_with("phishing").mark_clean_refusal
  end

  test "an item that is already marked clean cannot be marked again" do
    domain = domain_with("suspicious")
    domain.mark_as_clean!(user: @user)

    assert_equal :already_marked_clean, domain.mark_clean_refusal
    error = assert_raises(ArgumentError) { domain.mark_as_clean!(user: @user) }
    assert_equal Classifiable::REFUSAL_MESSAGES[:already_marked_clean], error.message
  end

  test "mark_as_clean! on a stale copy of an item marked clean is refused and keeps the first mark" do
    domain = domain_with("suspicious")
    stale = Phish::Domain.find(domain.id)
    first = create_test_user(access_level: :trusted)
    domain.mark_as_clean!(user: first)
    marked_at = domain.reload.marked_clean_at

    error = assert_raises(ArgumentError) { stale.mark_as_clean!(user: @user) }
    assert_equal Classifiable::REFUSAL_MESSAGES[:already_marked_clean], error.message
    domain.reload
    assert_equal first.id, domain.marked_clean_by_id
    assert_equal marked_at, domain.marked_clean_at
  end
end
