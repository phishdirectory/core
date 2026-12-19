# frozen_string_literal: true

module McpTools
  # A tool call that cannot run: a bad argument, a record that is not found,
  # a guard that fails. The message goes back to the client as a tool error,
  # so it says the cause and the next call that helps.
  #
  # code is the error code in the structured result (Schemas::ERROR).
  # retry_after_seconds is set when a later call can work.
  class ToolError < StandardError
    attr_reader :code, :retry_after_seconds

    def initialize(message, code: "invalid_argument", retry_after_seconds: nil)
      super(message)
      @code = code
      @retry_after_seconds = retry_after_seconds
    end
  end
end
