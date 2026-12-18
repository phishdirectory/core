# frozen_string_literal: true

# Route constraint for the mounted admin engines, which have no controller of
# ours to check access in:
#
#   constraints AdminConstraint.new(minimum_level: :superadmin) do
#     mount MissionControl::Jobs::Engine => "/jobs"
#   end
class AdminConstraint
  def initialize(minimum_level: :admin)
    @minimum_level = minimum_level
  end

  def matches?(request)
    user = User::Session.from_cookie(request.session)&.user
    user.present? && user.at_least?(@minimum_level)
  end
end
