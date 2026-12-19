# frozen_string_literal: true

module McpTools
  # pd_check_values: checks many values, of one kind or of mixed kinds, in one
  # call. It uses the steps of the bulk API (Phish::BulkObserve), but an
  # invalid value does not stop the call: it is listed in invalid with a
  # reason, and the valid values are checked.
  class CheckBulk < BaseTool
    MAX_VALUES = Api::V1::ObservableChecks::MAX_BULK

    tool_name "pd_check_values"
    title "Check many values"
    description "Checks up to #{MAX_VALUES} links, domains, email addresses and phone numbers in one call, " \
                "of one kind or mixed. Use it for every value in a message, not one pd_check_value per value. " \
                "results keeps the input order, with each value once. A value that is not valid goes in " \
                "invalid with the reason, and the others are still checked. When a result has check_status " \
                "running, call again after its retry_after_seconds. For the reasons behind a verdict, call " \
                "pd_get_verdict."
    input_schema(
      properties: {
        values: {
          type: "array", items: { type: "string" }, minItems: 1, maxItems: MAX_VALUES,
          description: "1 to #{MAX_VALUES} values. The limit is for all kinds together."
        },
        kind: Check::KIND_INPUT.merge(description: "The kind of every value. #{Check::KIND_INPUT[:description]}")
      },
      required: [ "values" ]
    )
    output_schema Schemas.object(
      results: Schemas.array(Check::RESULT),
      invalid: Schemas.array(Schemas.object(value: Schemas::STRING, reason: Schemas::STRING))
    )
    annotations(read_only_hint: false, destructive_hint: false, idempotent_hint: true, open_world_hint: true)
    requires_scope "check"
    min_level :user

    def perform(values:, kind: nil)
      inputs = Array(values).map { |input| input.to_s.strip }.uniq
      raise ToolError, "Pass 1 to #{MAX_VALUES} values." if inputs.empty?
      raise ToolError, "Pass at most #{MAX_VALUES} values in one call. Split the list." if inputs.size > MAX_VALUES

      kind_model(kind) if kind
      invalid = []
      by_kind = Hash.new { |hash, key| hash[key] = [] }
      inputs.each do |input|
        if (reason = invalid_reason(input, kind))
          invalid << { value: input, reason: reason }
        else
          name = (kind || McpTools.detect_kind(input)).to_s
          by_kind[name] << input
        end
      end

      { results: observe_in_order(inputs, by_kind), invalid: invalid }
    end

    private

    # Observes each kind's values in one batch, then puts the results back in
    # the order of the inputs. Inputs that normalize to one value give one
    # result.
    def observe_in_order(inputs, by_kind)
      results = {}
      by_kind.each do |kind, kind_inputs|
        model = kind_model(kind)
        values = kind_inputs.index_with { |input| model.normalize(input) }
        records = Phish::BulkObserve.observe(model, values.values.uniq).index_by(&:observed_value)
        values.each { |input, value| results[input] = [ kind, value, records.fetch(value) ] }
      end

      seen = Set.new
      inputs.filter_map do |input|
        kind, value, record = results[input]
        next if record.nil? || !seen.add?([ kind, value ])

        Check.result_for(kind, record)
      end
    end
  end
end
