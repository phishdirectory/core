# frozen_string_literal: true

module McpTools
  # Base for every MCP tool.
  #
  # A subclass sets its name, description, input schema and output schema,
  # then the scope it needs (requires_scope, from McpTools::Scopes) and the
  # lowest account level that may call it (min_level). Set both after the
  # description: requires_scope adds a sentence to it. The subclass defines
  # perform(**arguments), which returns a Hash. The tool sends the Hash as
  # structured content and as JSON text.
  #
  # Every tool takes an optional intent argument (INTENT_SCHEMA): one or two
  # sentences from the agent on why it calls the tool. The input schema of
  # each tool gets it, perform never sees it as an argument (the tool reads
  # it as #intent), and McpController records it with the request
  # (api_requests.mcp_intent).
  #
  # Errors: a McpTools::ToolError, a record that is not found and a record
  # that is not valid become a tool result with isError and a message that
  # says what to do. Any other error goes to the error reporter, and the
  # client gets "Internal error. Try again later." That includes an
  # ArgumentError, because most of them are bugs ("wrong number of
  # arguments"). When a model raises an ArgumentError that the agent can
  # fix, rescue it where the tool calls the model and raise a ToolError.
  class BaseTool < MCP::Tool
    READ_ONLY = {
      read_only_hint: true,
      destructive_hint: false,
      idempotent_hint: true,
      open_world_hint: false
    }.freeze

    INTENT_SCHEMA = {
      type: "string",
      description: "One or two sentences: why you call this tool now. phish.directory reads it to improve " \
                   "the tools. Leave out names and other personal details."
    }.freeze

    INTERNAL_ERROR = "Internal error. Try again later."
    NOT_FOUND = "Not found."

    class << self
      def inherited(subclass)
        super
        subclass.annotations(READ_ONLY)
      end

      attr_reader :required_scope

      # The lowest account level (AccessLevel) that sees and calls the tool.
      def min_level(level = nil)
        return @min_level || :user if level.nil?

        @min_level = level.to_sym
      end

      # The scope (McpTools::Scopes) that the token must hold. A scope other
      # than check adds a fixed sentence to the description, so the agent
      # can tell the person which scope to add.
      def requires_scope(name)
        name = name.to_s
        raise ArgumentError, "unknown MCP scope #{name}" unless Scopes::BY_NAME.key?(name)

        @required_scope = name
        description("#{description} Needs the #{Scopes.label(name)} scope.") unless name == Scopes::ALWAYS
      end

      # The tool is in tools/list for the person: their account level is high
      # enough and the phase of its scope is on for them.
      def visible_to?(user)
        return false unless user.at_least?(min_level)

        scope = Scopes::BY_NAME.fetch(required_scope)
        scope.phase == 1 || Flipper.enabled?(Scopes::STAFF_FLAG, user)
      end

      # The input schema of the tool, with the intent argument added.
      def input_schema_value
        own = super
        return @input_schema_with_intent if own.equal?(@input_schema_base)

        schema = own.to_h
        @input_schema_base = own
        @input_schema_with_intent = MCP::Tool::InputSchema.new(
          schema.merge(properties: schema.fetch(:properties, {}).merge(intent: INTENT_SCHEMA))
        )
      end

      # The annotations carry the tool's title as well. Directories read
      # annotations.title, not the top-level title.
      def annotations_value
        value = super
        return value if value.nil? || value.title || title_value.nil?

        MCP::Tool::Annotations.new(
          read_only_hint: value.read_only_hint,
          destructive_hint: value.destructive_hint,
          idempotent_hint: value.idempotent_hint,
          open_world_hint: value.open_world_hint,
          title: title_value
        )
      end

      def call(server_context:, **arguments)
        user = server_context[:user]
        unless Array(server_context[:scopes]).include?(required_scope)
          return error_response(missing_scope_message)
        end
        unless user&.at_least?(min_level)
          return error_response("Your account level cannot use #{tool_name}.")
        end

        intent = arguments[:intent] || arguments["intent"]
        arguments = arguments.except(:intent, "intent")
        unknown = arguments.keys.map(&:to_s) - argument_names
        raise ToolError, unknown_arguments_message(unknown) if unknown.any?

        tool = new(user, server_context: server_context, intent: intent.is_a?(String) ? intent : nil)
        data = tool.perform(**arguments.symbolize_keys)
        # A write tool asks the person to confirm first (McpTools::Confirmation).
        return data if data.is_a?(MCP::Server::InputRequiredResult)

        content = [ { type: "text", text: data.to_json } ]
        tool.notes(data).each { |note| content << { type: "text", text: note } }
        MCP::Tool::Response.new(content, structured_content: data)
      rescue ToolError => e
        error_response(e.message)
      rescue ActiveRecord::RecordNotFound
        error_response(NOT_FOUND)
      rescue ActiveRecord::RecordInvalid => e
        error_response(e.record.errors.full_messages.to_sentence.presence || e.message)
      rescue StandardError => e
        Rails.error.report(e, handled: true, context: { user_id: user&.id, tool: tool_name })
        error_response(INTERNAL_ERROR)
      end

      private

      # The SDK checks the arguments against the input schema, but the schema
      # allows other keys. perform would then raise ArgumentError with a
      # message that names no argument.
      def argument_names
        input_schema_value.to_h.fetch(:properties, {}).keys.map(&:to_s) - [ "intent" ]
      end

      def unknown_arguments_message(unknown)
        accepted = argument_names.empty? ? "no arguments" : "only #{argument_names.join(', ')}"
        "Unknown argument #{unknown.join(', ')}. #{tool_name} takes #{accepted}."
      end

      def missing_scope_message
        label = Scopes.label(required_scope)
        "This needs the #{label} scope, which this connection does not have. Tell the person to " \
          "disconnect phish.directory in this app, connect again, and check \"#{label}\" on the consent page. " \
          "Do not call the tool again until then."
      end

      # Only text. The output schema of the tool describes the success
      # result, and a strict client checks structuredContent against it on
      # an error too. So the message says all: the cause, the next step and,
      # when a later call can work, when to try again.
      def error_response(message)
        MCP::Tool::Response.new([ { type: "text", text: message } ], error: true)
      end
    end

    # intent: the intent argument of the call. perform does not get it as an
    # argument; a tool that stores it (pd_feedback) reads it here.
    attr_reader :user, :server_context, :intent

    def initialize(user, server_context: nil, intent: nil)
      @user = user
      @server_context = server_context
      @intent = intent
    end

    def perform(**)
      raise NotImplementedError
    end

    # More text items after the JSON text, for what the data alone does not
    # say. A tool overrides it.
    def notes(_data) = []

    private

    # The model of a kind name, or a ToolError that lists the kinds.
    def kind_model(kind)
      McpTools::KIND_MODELS.fetch(kind.to_s) do
        raise ToolError, "Unknown kind #{kind}. Use one of: #{McpTools::KINDS.join(', ')}."
      end.model
    end

    # The kind and normalized value of an input. Without kind, the kind is
    # detected (McpTools.detect_kind). Raises a ToolError when the model says
    # that the value is not valid.
    def kind_and_value(input, kind = nil)
      error = invalid_reason(input, kind)
      raise ToolError, error if error

      name = (kind || McpTools.detect_kind(input)).to_s
      [ name, kind_model(name).normalize(input.to_s.strip) ]
    end

    # Why the input is not a valid value, or nil when it is valid.
    def invalid_reason(input, kind = nil)
      name = (kind || McpTools.detect_kind(input)).to_s
      model = kind_model(name)
      value = model.normalize(input.to_s.strip)
      return if input.to_s.strip.present? && model.valid_value?(value)

      label = name.humanize(capitalize: false)
      if kind
        "Not a valid #{label}."
      else
        "Not a valid #{label}. The value was read as a #{label}; pass kind (#{McpTools::KINDS.join(', ')}) " \
          "if it is another kind."
      end
    end
  end
end
