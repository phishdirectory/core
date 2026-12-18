# frozen_string_literal: true

module Dashboard
  # One controller behind every dashboard lookup. A lookup that reached no
  # vendor shows as failed, not as an unknown verdict.
  class ChecksController < BaseController
    Result = Struct.new(
      :value, :verdict, :confidence, :sources, :last_checked, :created_at,
      :details, :note, :failed,
      keyword_init: true
    ) do
      def failed? = failed
      def verdict_known? = verdict.present? && verdict != "unknown"
    end

    before_action :load_check_type

    def new
      @result = nil
      render :new
    end

    def create
      input = params[@check.param]

      if input.blank?
        flash.now[:alert] = "Enter #{@check.field_label.downcase} to check."
        return render :new
      end

      @value = @check.model.normalize(input)

      unless @check.model.valid_value?(@value)
        flash.now[:alert] = @check.invalid_message
        return render :new
      end

      @result = perform_check(input)
      render :new
    end

    private

    def load_check_type
      @check = Checks::Base.for(params[:type])
    end

    def perform_check(original_input)
      record = @check.model.find_or_create_for(@value)
      failed = !record.refresh!
      record.reload

      Result.new(
        value: @value,
        verdict: record.classification || "unknown",
        confidence: record.confidence_score,
        sources: record.verdict&.source_entries || [],
        last_checked: record.last_checked_at,
        created_at: record.created_at,
        details: @check.details(record),
        note: @check.normalization_note(original_input, @value),
        failed: failed
      )
    end
  end
end
