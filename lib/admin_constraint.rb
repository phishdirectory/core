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
    # Reads the session without recording the visit. Engines whose
    # controllers inherit ApplicationController record it themselves, and
    # recording it here as well wrote it twice per request.
    user = User::Session.find_active(request.session[User::Session::COOKIE_KEY])&.user
    user.present? && user.at_least?(@minimum_level)
  end
end
