# frozen_string_literal: true

require "test_helper"

# Auth tokens are stored as digests. Read access to the users table used to be
# account takeover for anyone with a link outstanding.
class UserAuthTokenTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  KINDS = User::EmailedTokens::KINDS.keys

  setup do
    @user = create_test_user
  end

  test "only the digest of a token is persisted" do
    KINDS.each do |kind|
      token = @user.issue_token!(kind)

      stored = User.find(@user.id)[User.digest_column(kind)]
      assert_equal SecretDigest.call(token), stored, kind
      assert_not_equal token, stored, kind
    end
  end

  test "a stolen digest cannot be used as a token" do
    @user.issue_token!(:magic_link)
    digest = @user.reload.magic_link_token_digest

    assert_nil User.find_by_token(:magic_link, digest),
               "presenting the stored value must not authenticate anyone"
  end

  test "a user is found by each kind of raw token" do
    KINDS.each do |kind|
      token = @user.issue_token!(kind)

      assert_equal @user, User.find_by_token(kind, token), kind
    end
  end

  test "a token of one kind does not find the user as another kind" do
    token = @user.issue_token!(:password_reset)

    assert_nil User.find_by_token(:magic_link, token)
  end

  test "an unknown or blank token finds nobody" do
    assert_nil User.find_by_token(:magic_link, "nope")
    assert_nil User.find_by_token(:magic_link, nil)
    assert_nil User.find_by_token(:magic_link, "")
  end

  test "an unknown kind is an error, not a column name" do
    assert_raises(KeyError) { User.find_by_token(:session, "anything") }
  end

  test "one user's token does not match another user" do
    other = create_test_user
    token = @user.issue_token!(:magic_link)
    other.issue_token!(:magic_link)

    assert_equal @user, User.find_by_token(:magic_link, token)
  end

  test "a fresh magic link is valid and an expired one is not" do
    @user.issue_token!(:magic_link)
    assert @user.token_valid?(:magic_link)

    @user.update!(magic_link_expires_at: 1.minute.ago)
    assert_not @user.token_valid?(:magic_link)
  end

  test "a confirmation link expires a day after it is sent" do
    @user.issue_token!(:confirmation)
    assert @user.token_valid?(:confirmation)

    @user.update!(confirmation_sent_at: 25.hours.ago)
    assert_not @user.token_valid?(:confirmation)
  end

  test "a redeemed magic link cannot be reused" do
    token = @user.issue_token!(:magic_link)

    assert @user.redeem_token(:magic_link)
    assert @user.reload.magic_link_used_at.present?
    assert_not @user.token_valid?(:magic_link)
    assert_not @user.redeem_token(:magic_link)
    assert_nil User.find_by_token(:magic_link, token)
  end

  test "a token loaded twice is redeemed only once" do
    KINDS.each do |kind|
      @user.issue_token!(kind)
      first = User.find(@user.id)
      second = User.find(@user.id)
      changes = kind == :password_reset ? { password: "Str0ng-Passw0rd!", password_confirmation: "Str0ng-Passw0rd!" } : {}

      assert first.redeem_token(kind, **changes), kind
      assert second.token_valid?(kind), "#{kind}: the second copy is stale"
      assert_not second.redeem_token(kind, **changes), kind
    end
  end

  test "a magic link used before redeeming cleared the digest cannot be reused" do
    token = @user.issue_token!(:magic_link)
    @user.update!(magic_link_used_at: Time.current)

    assert_not @user.token_valid?(:magic_link)
    assert_equal @user, User.find_by_token(:magic_link, token)
    assert_not @user.redeem_token(:magic_link)
  end

  test "a new magic link is valid after an earlier one was used" do
    @user.update!(magic_link_used_at: 1.minute.ago)
    @user.issue_token!(:magic_link)

    assert @user.token_valid?(:magic_link)
  end

  test "a magic link issued in the same instant as the last redemption is valid" do
    freeze_time do
      @user.issue_token!(:magic_link)
      assert @user.redeem_token(:magic_link)
      @user.issue_token!(:magic_link)

      assert @user.token_valid?(:magic_link)
    end
  end

  test "confirming clears the stored digest and verifies the address" do
    @user.issue_token!(:confirmation)

    assert @user.confirm_email

    @user.reload
    assert_nil @user.confirmation_token_digest
    assert @user.confirmed?
    assert @user.email_verified?
    assert_not @user.token_valid?(:confirmation)
  end

  test "resetting a password clears the stored digest" do
    @user.issue_token!(:password_reset)

    assert @user.reset_password("Str0ng-Passw0rd!", "Str0ng-Passw0rd!")

    assert_nil @user.reload.password_reset_token_digest
    assert_not @user.token_valid?(:password_reset)
  end

  test "a reset with a weak password keeps the token" do
    @user.issue_token!(:password_reset)

    assert_not @user.reset_password("weak", "weak")

    assert @user.token_valid?(:password_reset), "the record in memory still holds the token"
    assert @user.errors[:password].any?
    assert @user.reload.token_valid?(:password_reset)
  end

  test "an expired password reset token is refused" do
    @user.issue_token!(:password_reset)
    @user.update!(password_reset_expires_at: 1.minute.ago)

    assert_not @user.token_valid?(:password_reset)
    assert_not @user.reset_password("Str0ng-Passw0rd!", "Str0ng-Passw0rd!")
  end

  test "the mail issues the token it carries" do
    ActionMailer::Base.deliveries.clear
    perform_enqueued_jobs { @user.send_token(:magic_link) }

    mail = ActionMailer::Base.deliveries.last
    raw_token = mail.text_part.body.to_s[%r{magic_link/([\w-]+)}, 1]

    assert_equal [ @user.email ], mail.to
    assert_equal @user, User.find_by_token(:magic_link, raw_token)
  end

  test "no raw token is put in the job queue" do
    User::EmailedTokens::KINDS.each_key do |kind|
      @user.send_token(kind)

      _mailer, _action, _delivery, options = ActiveJob::Arguments.deserialize(enqueued_jobs.last[:args])
      assert_equal({ user: @user }, options[:params], kind)
      assert_not @user.reload.token_valid?(kind), "#{kind}: nothing is issued until the mail renders"
    end
  end

  test "mail goes on the emails queue" do
    @user.send_token(:password_reset)

    assert_equal "emails", enqueued_jobs.last[:queue]
  end

  test "a reset with a blank password keeps the token and fails" do
    @user.issue_token!(:password_reset)

    assert_not @user.reset_password("", "")

    assert @user.errors.added?(:password, :blank)
    assert @user.reload.token_valid?(:password_reset)
  end

  test "a reset with a mismatched confirmation keeps the token and fails" do
    @user.issue_token!(:password_reset)

    assert_not @user.reset_password("Str0ng-Passw0rd!", "Different-Passw0rd!")

    assert @user.errors.of_kind?(:password_confirmation, :confirmation)
    assert @user.reload.token_valid?(:password_reset)
    assert_not @user.has_password?
  end
end
