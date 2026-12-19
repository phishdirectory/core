# frozen_string_literal: true

module Api
  module V1
    # The check and bulk endpoints every kind shares. A lookup answers from the
    # stored verdict at once and queues a fresh check when that verdict is
    # stale.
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

        render json: observable_model.observe(value).as_api_json
      end

      def bulk
        inputs = Array(params[bulk_param]).compact.map { |input| input.to_s.strip }.uniq
        return bad_request("Missing required parameter: #{bulk_param}") if inputs.empty?
        return bad_request("Maximum #{MAX_BULK} #{bulk_label} per request") if inputs.size > MAX_BULK

        checked = Phish::BulkObserve.validate(observable_model, inputs)
        if checked[:invalid].any?
          return render json: { error: invalid_message, "invalid_#{bulk_param}": checked[:invalid].first(10) }, status: :bad_request
        end

        records = Phish::BulkObserve.observe(observable_model, checked[:values])
        results = records.map(&:as_api_json)
        render json: { results: results, count: results.size }
      end

      private

      def bad_request(message)
        render json: { error: message }, status: :bad_request
      end
    end
  end
end
