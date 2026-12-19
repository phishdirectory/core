# frozen_string_literal: true

module Admin
  module Report
    class CasesController < Admin::BaseController
      before_action :set_case, only: [ :show, :retry_submission, :escalate, :resolve, :rotate_public_link ]

      def index
        @cases = ::Report::Case
          .includes(:submissions, :reportable)
          .order(created_at: :desc)
          .page(params[:page])

        if params[:status].present?
          @cases = @cases.where(status: params[:status])
        end

        if params[:manual_review] == "true"
          @cases = @cases.needs_manual_review
        end

        @cases = @cases.disputed if params[:disputed] == "true"

        @cases = @cases.search(params[:q]) if params[:q].present?
        @disputed_case_ids = ::Report::CaseDispute.under_review.where(case_id: @cases.map(&:id)).distinct.pluck(:case_id).to_set
      end

      def show
        @submissions = @case.submissions.includes(:abuse_contact).order(created_at: :asc)
        @emails = @case.emails.order(received_at: :desc)
        @disputes = @case.disputes.includes(:emails, :resolved_by).order(created_at: :desc)
      end

      def retry_submission
        submission_id = params[:submission_id]
        submission = @case.submissions.find_by_public_id!(submission_id)

        if submission.may_retry_submission?
          submission.retry_submission!
          ::Report::SubmitReportJob.perform_later(submission.id)

          redirect_to admin_report_case_path(@case),
                      notice: "Submission queued for retry."
        else
          redirect_to admin_report_case_path(@case),
                      alert: "Cannot retry this submission."
        end
      end

      def escalate
        if @case.may_escalate?
          @case.escalate!

          ::Report::TeamNotificationMailer.with(case: @case, reason: "Manual escalation by #{current_user.pd_id}")
            .case_escalated
            .deliver_later

          redirect_to admin_report_case_path(@case),
                      notice: "Case escalated. Team has been notified."
        else
          redirect_to admin_report_case_path(@case),
                      alert: "Cannot escalate this case."
        end
      end

      def resolve
        if @case.may_resolve?
          @case.resolve!

          redirect_to admin_report_case_path(@case),
                      notice: "Case marked as resolved."
        else
          redirect_to admin_report_case_path(@case),
                      alert: "Cannot resolve this case."
        end
      end

      # Takes the public evidence page down: the old link stops working at
      # once. Reports already sent keep the old link.
      def rotate_public_link
        @case.rotate_public_token!
        # PaperTrail skips the token, so this line is the record of who replaced it.
        Rails.logger.info("[PublicLink] replaced case=#{@case.case_number} by=#{current_user.pd_id}")

        redirect_to admin_report_case_path(@case),
                    notice: "Public link replaced. The old link no longer works."
      end

      private

      def set_case
        @case = ::Report::Case.find_by_public_id!(params[:id])
      end
    end
  end
end
