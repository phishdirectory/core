# frozen_string_literal: true

require "test_helper"

# Pins what the dashboard and the admin case pages do through the model
# methods that the review and case tools also call.
class StaffModelPathsTest < ActionDispatch::IntegrationTest
  include ActiveJob::TestHelper

  def category
    Scam.taxonomy_for_select.first[:value]
  end

  def item_with(classification, model: Phish::Domain)
    value = model == Phish::Domain ? "item-#{SecureRandom.hex(4)}.com" : "https://item-#{SecureRandom.hex(4)}.example/a"
    record = model.create!(model.observed_attribute => value, last_checked_at: 1.hour.ago)
    record.update!(verdict: Verdict.create!(classification: classification, confidence_score: 0.9))
    record
  end

  def classification_path(item)
    dashboard_classification_path(type: item.class.kind, id: item.public_id)
  end

  def submit(item, **params)
    post classification_path(item), params: { scam_category: category }.merge(params)
  end

  def submit_mark_clean(item, **params)
    post "#{classification_path(item)}/mark_clean", params: params
  end

  # The classification pages for a trusted user.
  class Dashboard < StaffModelPathsTest
    setup do
      @user = create_test_user(access_level: :trusted)
      sign_in(@user)
    end

    test "create classifies a dangerous item" do
      item = item_with("phishing")
      next_item = item_with("phishing", model: Phish::Url)

      submit(item)

      assert_equal "Classification submitted successfully", flash[:success]
      assert_equal 1, item.scam_classifications.where(user: @user).count
      assert_redirected_to dashboard_classification_path(type: "url", id: next_item.public_id)
    end

    test "create with finish goes back to the list" do
      item = item_with("phishing")

      submit(item, commit: "finish")

      assert_equal "Classification submitted successfully", flash[:success]
      assert_redirected_to dashboard_classifications_path
    end

    test "create refuses an item that this person classified" do
      item = item_with("phishing")
      item.add_classification!(user: @user, category: category)

      submit(item)

      assert_equal "You have already classified this item", flash[:alert]
      assert_redirected_to dashboard_classifications_path
      assert_equal 1, item.scam_classifications.count
    end

    test "create refuses an item that is not dangerous" do
      item = item_with("clean")

      submit(item)

      assert_equal "This item cannot be classified (not phishing or suspicious)", flash[:alert]
      assert_redirected_to dashboard_classifications_path
      assert_equal 0, item.scam_classifications.count
    end

    test "create refuses an item marked clean and keeps the finish button" do
      item = item_with("suspicious")
      item.mark_as_clean!(user: @user)

      submit(item, commit: "finish")

      assert_equal Classifiable::REFUSAL_MESSAGES[:marked_clean], flash[:alert]
      assert_redirected_to dashboard_classifications_path
      assert_equal 0, item.scam_classifications.count
    end

    test "create refuses an item marked clean and goes to the next item without finish" do
      item = item_with("suspicious")
      item.mark_as_clean!(user: @user)
      next_item = item_with("phishing", model: Phish::Url)

      submit(item)

      assert_equal Classifiable::REFUSAL_MESSAGES[:marked_clean], flash[:alert]
      assert_redirected_to dashboard_classification_path(type: "url", id: next_item.public_id)
    end

    test "mark_clean marks a suspicious item" do
      item = item_with("suspicious")

      submit_mark_clean(item, commit: "finish")

      assert_equal "Item marked as clean", flash[:success]
      assert_redirected_to dashboard_classifications_path
      assert item.reload.marked_clean?
      assert_equal @user.id, item.marked_clean_by_id
    end

    test "mark_clean refuses an item that is not suspicious" do
      item = item_with("phishing")

      submit_mark_clean(item)

      assert_equal "Only suspicious items can be marked as clean", flash[:alert]
      assert_not item.reload.marked_clean?
    end

    test "mark_clean refuses an item that is marked clean already" do
      item = item_with("suspicious")
      item.mark_as_clean!(user: @user)

      submit_mark_clean(item)

      assert_equal "This item has already been marked as clean", flash[:alert]
    end
  end

  # The admin case actions.
  class AdminCases < StaffModelPathsTest
    include ActionMailer::TestHelper

    setup do
      @admin = create_test_user(access_level: :admin)
      sign_in(@admin)
      @case = create_test_report_case
      @contact = create_test_abuse_contact
    end

    test "escalate escalates the case and emails the team" do
      assert_enqueued_email_with Report::TeamNotificationMailer, :case_escalated,
                                 params: { case: @case, reason: "Manual escalation by #{@admin.pd_id}" } do
        post escalate_admin_report_case_path(@case)
      end

      assert_redirected_to admin_report_case_path(@case)
      assert_equal "Case escalated. Team has been notified.", flash[:notice]
      assert @case.reload.escalated?
      assert_equal @admin.pd_id, @case.versions.last.whodunnit
    end

    test "escalate refuses a case that cannot be escalated" do
      @case.update_columns(status: "resolved")

      assert_no_enqueued_emails do
        post escalate_admin_report_case_path(@case)
      end

      assert_redirected_to admin_report_case_path(@case)
      assert_equal "Cannot escalate this case.", flash[:alert]
    end

    test "retry_submission queues a failed submission" do
      submission = create_test_submission(@case, @contact)
      submission.update_columns(status: "failed", attempts: 3, last_error: "boom")

      assert_enqueued_with(job: Report::SubmitReportJob, args: [ submission.id ]) do
        post retry_submission_admin_report_case_path(@case, submission_id: submission.public_id)
      end

      assert_redirected_to admin_report_case_path(@case)
      assert_equal "Submission queued for retry.", flash[:notice]
      assert submission.reload.pending?
      assert_equal @admin.pd_id, submission.versions.last.whodunnit
    end

    test "retry_submission refuses a submission that has not failed" do
      submission = create_test_submission(@case, @contact)

      assert_no_enqueued_jobs(only: Report::SubmitReportJob) do
        post retry_submission_admin_report_case_path(@case, submission_id: submission.public_id)
      end

      assert_redirected_to admin_report_case_path(@case)
      assert_equal "Cannot retry this submission.", flash[:alert]
    end

    test "retry_submission answers not found for the submission of another case" do
      other = create_test_report_case
      submission = create_test_submission(other, @contact)
      submission.update_columns(status: "failed")

      assert_no_enqueued_jobs(only: Report::SubmitReportJob) do
        post retry_submission_admin_report_case_path(@case, submission_id: submission.public_id)
      end

      assert_response :not_found
      assert submission.reload.failed?
    end
  end
end
