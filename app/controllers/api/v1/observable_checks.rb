# frozen_string_literal: true

module Api
  module V1
    # The check and bulk endpoints every kind shares. A lookup answers from the
    # stored verdict at once and queues a fresh check when that verdict is
    # missing or older than Phish::Observable::ACTIVE_QUERY_THRESHOLD.
    module ObservableChecks
      extend ActiveSupport::Concern

      MAX_BULK = 100

      included do
        class_attribute :observable_model, :single_param, :bulk_param, :bulk_label, :invalid_message
      end

      class_methods do
        def checks(model, param:, bulk_param:, bulk_label:, invalid_message:)
          self.observable_model = model
          self.single_param = param
          self.bulk_param = bulk_param
          self.bulk_label = bulk_label
          self.invalid_message = invalid_message
        end
      end

      def check
        input = params[single_param].to_s.strip
        return bad_request("Missing required parameter: #{single_param}") if input.blank?

        value = observable_model.normalize(input)
        return bad_request(invalid_message) unless observable_model.valid_value?(value)

        record = observable_model.find_or_create_for(value)
        record.touch_last_seen!
        record.enqueue_check if record.needs_check?(Phish::Observable::ACTIVE_QUERY_THRESHOLD)

        render json: record.as_api_json
      end

      def bulk
        inputs = Array(params[bulk_param]).compact.map { |input| input.to_s.strip }.uniq
        return bad_request("Missing required parameter: #{bulk_param}") if inputs.empty?
        return bad_request("Maximum #{MAX_BULK} #{bulk_label} per request") if inputs.size > MAX_BULK

        values = inputs.index_with { |input| observable_model.normalize(input) }
        invalid = values.reject { |_input, value| observable_model.valid_value?(value) }.keys
        if invalid.any?
          return render json: { error: invalid_message, "invalid_#{bulk_param}": invalid.first(10) }, status: :bad_request
        end

        records = find_or_create_all(values.values.uniq)
        records.each_value do |record|
          record.enqueue_check if record.needs_check?(Phish::Observable::ACTIVE_QUERY_THRESHOLD)
        end

        results = records.values.map(&:as_api_json)
        render json: { results: results, count: results.size }
      end

      private

      # Returns the records keyed by value, in the order of values.
      def find_or_create_all(values)
        attribute = observable_model.observed_attribute
        existing = observable_model.where(attribute => values).pluck(attribute)
        (values - existing).each { |value| observable_model.find_or_create_for(value) }

        scope = observable_model.where(attribute => values)
        scope.update_all(last_seen_at: Time.current)
        found = scope.includes(*observable_model.api_includes).index_by(&:observed_value)
        values.index_with { |value| found.fetch(value) }
      end

      def bad_request(message)
        render json: { error: message }, status: :bad_request
      end
    end
  end
end
