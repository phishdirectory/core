# frozen_string_literal: true

# The tools of the MCP server (POST /mcp, McpController). Each tool acts as
# the signed-in person and needs one OAuth scope (McpTools::Scopes) and an
# account level. McpTools::Server builds the server.
module McpTools
  # A kind of value that the tools check: its model, and the
  # Phish::Protection type when the kind can be protected.
  Kind = Data.define(:name, :model_name, :protection_type) do
    def model = model_name.constantize
  end

  # Every kind, by the name that Phish::Observable.kinds gives it. The model
  # is kept as a name, so a code reload in development does not keep an old
  # class.
  KIND_MODELS = Phish::Observable.kinds.to_h do |name, model|
    protection_type = model.name if Phish::Protection::PROTECTABLE_TYPES.include?(model.name)
    [ name, Kind.new(name: name, model_name: model.name, protection_type: protection_type) ]
  end.freeze

  KINDS = KIND_MODELS.keys.freeze

  module_function

  def all
    [
      Check, CheckBulk, GetVerdict, Whois, Feedback,
      GetNextReview, Classify, MarkClean, SkipReview,
      SearchCases, GetCase, EscalateCase, ResolveCase, RetrySubmission,
      ListProtections, AddProtection, RemoveProtection,
      SearchIokIndicators, UpdateIokIndicator
    ]
  end

  # The tools that the person sees in tools/list: their account level is at
  # or above the tool's minimum level, and the tool's phase is on for them.
  # The token's scopes do not change the list.
  def for(user)
    all.select { |tool| tool.visible_to?(user) }
  end

  def names = all.map(&:name_value)

  def find(name) = all.find { |tool| tool.name_value == name }

  # The kind of a value given without one. A value with a scheme or with a
  # "/" after the host is a URL, a value with "@" is an email, a value that
  # starts with "+" and has only digits (and phone separators) after it is a
  # phone number, and any other value is a domain.
  def detect_kind(value)
    value = value.to_s.strip
    return "url" if value.match?(%r{\A[a-z][a-z0-9+.\-]*://}i) || value.include?("/")
    return "email" if value.include?("@")
    return "phone_number" if value.match?(/\A\+[\d\s().\-]+\z/) && value.match?(/\d/)

    "domain"
  end
end
