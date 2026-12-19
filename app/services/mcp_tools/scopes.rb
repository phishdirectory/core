# frozen_string_literal: true

module McpTools
  # The five OAuth scopes of the MCP server.
  #
  # A tool runs only when the token holds its scope and the person's account
  # level is at or above the scope's minimum level. Phase 2 scopes also need
  # the mcp_staff_tools Flipper flag on for the person.
  #
  # config/initializers/doorkeeper.rb repeats the names as literals, and
  # test/integration/oauth_scopes_config_test.rb keeps the two lists in step.
  module Scopes
    Scope = Data.define(:name, :label, :description, :min_level, :phase)

    ALL = [
      Scope.new(name: "check", label: "Check",
                description: "Checks links, emails, phone numbers and domains",
                min_level: :user, phase: 1),
      Scope.new(name: "review", label: "Review queue",
                description: "Reads the review queue and classifies, clears or skips its items",
                min_level: :trusted, phase: 2),
      Scope.new(name: "cases", label: "Report cases",
                description: "Reads report cases, escalates or resolves them and retries submissions",
                min_level: :admin, phase: 2),
      Scope.new(name: "protections", label: "Protections",
                description: "Lists, adds and removes protected domains",
                min_level: :admin, phase: 2),
      Scope.new(name: "iok", label: "IOK indicators",
                description: "Reads IOK indicators and changes their state or severity",
                min_level: :admin, phase: 2)
    ].freeze

    NAMES = ALL.map(&:name).freeze
    BY_NAME = ALL.index_by(&:name).freeze
    ALWAYS = "check"
    STAFF_FLAG = :mcp_staff_tools

    module_function

    # The MCP scope names in a space-separated scope string, in ALL order.
    # Other words are dropped.
    def expand(string)
      words = string.to_s.split
      NAMES.select { |name| words.include?(name) }
    end

    # The scopes that the person may grant: their level is high enough, and
    # the scope's phase is on for them.
    def consentable_for(user)
      staff_tools = nil
      ALL.select do |scope|
        next false unless user.at_least?(scope.min_level)
        next true if scope.phase == 1

        staff_tools = Flipper.enabled?(STAFF_FLAG, user) if staff_tools.nil?
        staff_tools
      end
    end

    def label(name)
      BY_NAME[name.to_s]&.label || name.to_s
    end
  end
end
