# frozen_string_literal: true

module Dashboard
  class ClassificationsController < BaseController
    before_action :require_trusted!
    before_action :set_classifiable, only: [ :show, :create, :mark_clean, :skip ]

    # The dashboard keeps its own text for each refusal of the model.
    CLASSIFICATION_REFUSALS = {
      already_classified: "You have already classified this item",
      not_classifiable: "This item cannot be classified (not phishing or suspicious)",
      marked_clean: Classifiable::REFUSAL_MESSAGES[:marked_clean]
    }.freeze

    MARK_CLEAN_REFUSALS = {
      not_suspicious: "Only suspicious items can be marked as clean",
      already_marked_clean: "This item has already been marked as clean"
    }.freeze

    # GET /dashboard/classifications
    # Shows the classification queue for the current user
    def index
      @queue = review_queue.items(limit: 10)
      @next_item = review_queue.next_item
      @my_recent_classifications = current_user.scam_classifications
        .includes(:classifiable)
        .order(created_at: :desc)
        .limit(10)
      @stats = review_queue.stats
    end

    # GET /dashboard/classifications/:type/:id
    # Shows a single item to classify
    # Note: We don't show existing classifications to prevent bias
    def show
      if @classifiable.classified_by?(current_user)
        flash[:notice] = "You have already classified this item"
        redirect_to dashboard_classifications_path
        return
      end

      @taxonomy = Scam.taxonomy_for_select
    end

    # POST /dashboard/classifications/:type/:id
    # Submit a classification
    def create
      refusal = @classifiable.classification_refusal_for(current_user)
      if refusal
        flash[:alert] = CLASSIFICATION_REFUSALS.fetch(refusal)
        # A marked-clean item has always gone through the redirect of a
        # submitted form, so it keeps the "finish" button.
        redirect_to(refusal == :marked_clean ? after_submit_path : next_or_index)
        return
      end

      begin
        @classifiable.add_classification!(
          user: current_user,
          category: params[:scam_category],
          subcategory: params[:scam_subcategory].presence,
          notes: params[:notes].presence
        )
        flash[:success] = "Classification submitted successfully"
      rescue ArgumentError => e
        flash[:alert] = e.message
      end

      redirect_to after_submit_path
    end

    # POST /dashboard/classifications/:type/:id/mark_clean
    # Mark a suspicious item as clean (staff override)
    def mark_clean
      refusal = @classifiable.mark_clean_refusal
      if refusal
        flash[:alert] = MARK_CLEAN_REFUSALS.fetch(refusal)
        redirect_to next_or_index
        return
      end

      @classifiable.mark_as_clean!(user: current_user)
      flash[:success] = "Item marked as clean"

      redirect_to after_submit_path
    end

    # POST /dashboard/classifications/:type/:id/skip
    # Skip this item (moves it to the back of the user's queue)
    def skip
      @classifiable.record_skip!(current_user)
      flash[:notice] = "Item skipped - it will appear later in your queue"
      redirect_to next_or_index
    end

    private

    def require_trusted!
      unless current_user.trusted?
        flash[:alert] = "You must be a trusted user or higher to access classifications"
        redirect_to dashboard_root_path
      end
    end

    def set_classifiable
      type = params[:type]
      id = params[:id]

      unless Review::Queue::CLASSIFIABLE_KINDS.include?(type)
        raise ActiveRecord::RecordNotFound, "Unknown classifiable type: #{type}"
      end

      @classifiable = Phish::Observable.kind(type).find_by_public_id!(id)
    end

    def review_queue
      @review_queue ||= Review::Queue.new(current_user)
    end

    # Redirect based on which button was clicked.
    def after_submit_path
      params[:commit] == "finish" ? dashboard_classifications_path : next_or_index
    end

    def next_or_index
      item = review_queue.next_item
      if item
        dashboard_classification_path(type: item.class.kind, id: item.public_id)
      else
        dashboard_classifications_path
      end
    end
  end
end
