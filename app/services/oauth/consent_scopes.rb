# frozen_string_literal: true

module Oauth
  # The scopes of an MCP application's consent page (McpTools::Scopes), for
  # one person.
  #
  # 1. No requested scope means all five MCP scopes.
  # 2. A scope above the person's level, or of a phase that is off for them,
  #    is dropped.
  # 3. check is always granted and has no checkbox.
  # 4. Each scope left gets a checkbox. It starts checked only when the person
  #    gave it to this application before.
  # 5. The token holds check plus the checked scopes.
  #
  # The rules hold for a hand-made form post too: granted_scope never returns
  # a scope that requested_scope dropped.
  class ConsentScopes
    Item = Data.define(:scope, :checked)

    # requested: the scope string of the authorization request.
    # previous:  the scope string of the person's last token for this app, or nil.
    def initialize(user:, requested:, previous:)
      @user = user
      @requested = requested.presence ? McpTools::Scopes.expand(requested) : McpTools::Scopes::NAMES
      @previous = McpTools::Scopes.expand(previous)
    end

    def requested_scope
      allowed_names.join(" ")
    end

    # One checkbox per allowed scope except check, in McpTools::Scopes order.
    def items
      allowed_scopes
        .reject { |scope| scope.name == McpTools::Scopes::ALWAYS }
        .map { |scope| Item.new(scope: scope, checked: @previous.include?(scope.name)) }
    end

    def granted_scope(checked_names)
      checked = Array(checked_names).map(&:to_s)
      allowed_names.select { |name| name == McpTools::Scopes::ALWAYS || checked.include?(name) }.join(" ")
    end

    private

    def allowed_scopes
      @allowed_scopes ||= McpTools::Scopes.consentable_for(@user).select do |scope|
        scope.name == McpTools::Scopes::ALWAYS || @requested.include?(scope.name)
      end
    end

    def allowed_names
      allowed_scopes.map(&:name)
    end
  end
end
