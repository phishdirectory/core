# frozen_string_literal: true

module McpTools
  # Asks the person to confirm a change before a write tool makes it, with
  # MCP form elicitation (docs/designs/mcp-server.md, "Confirmation"). The
  # client shows the message and a "confirm" box, and the person accepts or
  # declines.
  #
  # The server is stateless, so it uses the multi round-trip form of MCP
  # 2026-07-28 (SEP-2322): the first call returns an input_required result,
  # and the client calls the tool again with the answer and the request
  # state. The tool runs again from the start, so every check runs again.
  #
  # A client that did not declare form elicitation on the 2026-07-28
  # protocol cannot answer. For it, #call returns :unsupported, and the tool
  # changes nothing (BaseWriteTool refuses with the page for the change).
  #
  # The SDK seals the request state (McpTools::Server.request_state_security):
  # the client cannot read or change it, and it is bound to the tool, the
  # arguments, the user and a 10 minute expiry. The state also holds a digest
  # of the message and of the version of the target: a value that the change
  # itself alters. A retry makes the change only if both are the same as
  # when the person saw the question. After the change the version is
  # different, so the same answer cannot make the change again.
  class Confirmation
    KEY = "confirm"

    REQUESTED_SCHEMA = {
      type: "object",
      properties: {
        confirm: {
          type: "boolean",
          title: "Make this change",
          description: "Check the box to make the change. Leave it clear to change nothing.",
          default: false
        }
      },
      required: [ "confirm" ]
    }.freeze

    def self.digest(message, version) = OpenSSL::Digest::SHA256.hexdigest(JSON.generate([ message, version&.to_s ]))

    def initialize(server_context, user:)
      @server_context = server_context
      @user = user
    end

    # version: a value that the change alters (see "Confirmation" in the
    # spec), or nil.
    #
    # Returns :accept, :decline, :cancel, :unsupported, or an
    # MCP::Server::InputRequiredResult that the tool returns to ask.
    def call(message, version: nil)
      digest = self.class.digest(message, version)
      question = input_required(message, digest)
      return :unsupported unless supported?(question)

      state = read_state
      return question unless state && state["u"] == @user.id && state["d"] == digest

      outcome(@server_context.input_response(KEY))
    end

    private

    # Only the 2026-07-28 protocol carries the client capabilities in each
    # request, and only it can carry an input_required result. On an older
    # protocol the server context is a Hash (or a context without an
    # envelope).
    def supported?(question)
      return false unless @server_context.respond_to?(:modern?) && @server_context.modern?

      capabilities = @server_context.client_capabilities
      capabilities.is_a?(Hash) && question.missing_client_capabilities(capabilities).empty?
    end

    def input_required(message, digest)
      MCP::Server::InputRequiredResult.new(
        input_requests: {
          KEY => {
            method: MCP::Methods::ELICITATION_CREATE,
            params: { mode: "form", message: message, requestedSchema: REQUESTED_SCHEMA }
          }
        },
        request_state: JSON.generate(u: @user.id, d: digest)
      )
    end

    # The SDK gives the state in plain text after it checks the seal. The
    # state comes from the client, so anything that is not the JSON object
    # that this class wrote counts as no state.
    def read_state
      state = @server_context.request_state
      return unless state.is_a?(String)

      parsed = JSON.parse(state)
      parsed if parsed.is_a?(Hash)
    rescue JSON::ParserError
      nil
    end

    # The answer comes from the client too. Anything that is not an accept
    # with confirm true, or a decline, counts as a cancel.
    def outcome(response)
      return :cancel unless response.is_a?(Hash)

      response = response.stringify_keys
      case response["action"]
      when "accept"
        content = response["content"]
        return :cancel unless content.is_a?(Hash)

        content.stringify_keys["confirm"] == true ? :accept : :decline
      when "decline" then :decline
      else :cancel
      end
    end
  end
end
