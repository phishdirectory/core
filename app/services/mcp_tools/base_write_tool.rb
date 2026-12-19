# frozen_string_literal: true

module McpTools
  # Base for an MCP tool that changes data as the person (phase 2).
  #
  # Before a write tool changes anything, it asks the person to confirm
  # (with_confirmation, McpTools::Confirmation). A client that cannot ask
  # gets a tool error with the page where the person can make the change
  # (refusal_url). The tool never makes a change that the person did not
  # confirm: text from another party could have told the agent to call it.
  #
  # A subclass defines perform, which runs its guards and then calls
  # with_confirmation, and refusal_url(target), the full URL of the page for
  # the change.
  class BaseWriteTool < BaseTool
    WRITE = {
      read_only_hint: false,
      destructive_hint: false,
      idempotent_hint: false,
      open_world_hint: false
    }.freeze

    REFUSAL = "This client cannot ask you to confirm changes. Make this change on this page: %s."

    # The most characters of a value that a question shows. A question puts
    # its action first and keeps the ID, so a long URL cannot hide either.
    LABEL_VALUE_LENGTH = 80

    NOT_CHANGED = "Nothing changed. The person did not confirm the change. Do not call the tool again unless " \
                  "the person asks for the change again."

    class << self
      def inherited(subclass)
        super
        subclass.annotations(WRITE)
      end

      # Marks a tool that deletes data (destructive), or that changes a
      # system outside phish.directory, such as an abuse contact
      # (open_world). Clients read these hints, so they must match what the
      # tool does.
      def write_hints(destructive: false, open_world: false)
        annotations(WRITE.merge(destructive_hint: destructive, open_world_hint: open_world))
      end
    end

    def notes(data)
      data[:not_changed].in?(%w[declined cancelled]) ? [ NOT_CHANGED ] : []
    end

    # The full URL of the page where the person can make the change without
    # the MCP client. target: what the tool passed to with_confirmation.
    def refusal_url(_target)
      raise NotImplementedError
    end

    private

    # Runs the block, which makes the change and returns the result, when
    # the person confirms. Otherwise returns the question for the client, or
    # the result of unchanged with not_changed set to "declined" or
    # "cancelled". A client that cannot ask gets a ToolError with
    # refusal_url(target).
    #
    # version: a value that the change itself alters ("Confirmation" in
    # docs/designs/mcp-server.md). It binds the answer to the state of the
    # target, so one answer cannot make the change twice.
    #
    # The block runs with the person's pd_id as the PaperTrail whodunnit,
    # as a change on the web does. McpController sets it for each request
    # too; this also covers a call that does not come through it.
    def with_confirmation(message, unchanged:, version:, target: nil)
      outcome = Confirmation.new(server_context, user: user).call(message, version: version)
      case outcome
      when :accept then PaperTrail.request(whodunnit: user.pd_id) { yield }
      when :unsupported then raise ToolError.new(format(REFUSAL, refusal_url(target)), code: "confirmation_unsupported")
      when MCP::Server::InputRequiredResult then outcome
      else unchanged.call.merge(changed: false, not_changed: outcome == :decline ? "declined" : "cancelled")
      end
    end

    # A value for a question, cut to LABEL_VALUE_LENGTH characters.
    def label_value(value) = value.to_s.truncate(LABEL_VALUE_LENGTH)

    # A version for with_confirmation from a record's updated_at, with the
    # microseconds of the Postgres timestamp. Every write to the record moves
    # it, and a change that is made and then undone does not give the same
    # value again. A status or a flag can come back to the value that the
    # person saw, so it is not a safe version.
    def updated_version(record) = record.updated_at&.utc&.iso8601(6)

    # A path of the site as a full URL, on the host of the request.
    def site_url(path)
      request = server_context.respond_to?(:[]) ? server_context[:request] : nil
      "#{Server.base_url(request)}#{path}"
    end

    def url_helpers = Rails.application.routes.url_helpers
  end
end
