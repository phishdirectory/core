# frozen_string_literal: true

module Admin
  module Report
    # Closes a dispute of a case's classification. See Report::CaseDispute.
    class CaseDisputesController < Admin::BaseController
      before_action :set_dispute

      def uphold
        note = params[:resolution_note].to_s.strip
        if note.blank?
          return back_to_case(alert: "Write why the classification stays. The sender gets this text.")
        end

        close { @dispute.uphold_by!(current_user, note: note) }
        back_to_case(notice: "Dispute upheld. Held reports are sent, and the sender has the reason.")
      end

      def overturn
        close { @dispute.overturn_by!(current_user, note: params[:resolution_note]) }
        back_to_case(notice: "Dispute accepted. The case is withdrawn, the site is protected and the sender is told.")
      end

      def dismiss
        close { @dispute.dismiss_by!(current_user, note: params[:resolution_note]) }
        back_to_case(notice: "Dispute dismissed. Held reports are sent. Nobody was emailed.")
      end

      private

      def set_dispute
        @case = ::Report::Case.find_by_public_id!(params[:case_id])
        @dispute = @case.disputes.find_by_public_id!(params[:id])
      end

      def close
        return back_to_case(alert: "This dispute is already closed.") unless @dispute.under_review?

        yield
      rescue AASM::InvalidTransition
        # Someone else closed it between the page load and this request.
        back_to_case(alert: "This dispute is already closed.")
      end

      def back_to_case(**flash)
        redirect_to admin_report_case_path(@case, anchor: "disputes"), **flash unless performed?
      end
    end
  end
end
