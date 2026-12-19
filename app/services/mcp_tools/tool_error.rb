# frozen_string_literal: true

module McpTools
  # A tool call that cannot run: a bad argument, a record that is not found,
  # a guard that fails. The message goes back to the client as a tool error,
  # so it says the cause and the next call that helps.
  #
  # The client gets only the message (BaseTool.error_response), so when a
  # later call can work, the message says when. code names the kind of
  # error for the code that raises and rescues it.
  class ToolError < StandardError
    attr_reader :code

    def initialize(message, code: "invalid_argument")
      super(message)
      @code = code
    end
  end
end
