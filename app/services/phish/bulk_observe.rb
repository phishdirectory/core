# frozen_string_literal: true

module Phish
  # The steps of a bulk check of one kind. The bulk API
  # (Api::V1::ObservableChecks) and the MCP tools (McpTools::CheckBulk) both
  # use them, so both treat values the same way.
  module BulkObserve
    module_function

    # Normalizes and checks the inputs. Writes nothing.
    # Returns { values:, invalid: }: values are the valid normalized values,
    # in input order and without repeats; invalid are the inputs, as given,
    # that are not valid.
    def validate(model, inputs)
      normalized = inputs.map { |input| [ input, model.normalize(input) ] }
      invalid, valid = normalized.partition { |_input, value| !model.valid_value?(value) }

      { values: valid.map(&:last).uniq, invalid: invalid.map(&:first) }
    end

    # Records that someone asked about each value, which must be valid:
    # creates the missing records, sets last_seen_at and queues a check for
    # each stale record. Returns the records in the order of values.
    def observe(model, values)
      records = find_or_create_all(model, values)
      records.each { |record| record.enqueue_check if record.stale? }
      records
    end

    def find_or_create_all(model, values)
      attribute = model.observed_attribute
      existing = model.where(attribute => values).pluck(attribute)
      (values - existing).each { |value| model.find_or_create_for(value) }

      scope = model.where(attribute => values)
      scope.update_all(last_seen_at: Time.current)
      found = scope.includes(*model.api_includes).index_by(&:observed_value)
      values.map { |value| found.fetch(value) }
    end
    private_class_method :find_or_create_all
  end
end
