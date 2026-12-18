# frozen_string_literal: true

# Activity timestamps written on every request: a user's last API call, an API
# key's last use, a session's last page view. Writing each one every time is an
# extra UPDATE per request for a value read at minute granularity at most, so
# a write happens only when the stored value is older than INTERVAL.
#
# The write skips validations, callbacks, updated_at and the paper trail: it
# records activity, not a change to the record.
module ThrottledTouch
  INTERVAL = 5.minutes

  private

  def touch_throttled(column)
    last = self[column]
    return if last.present? && last > INTERVAL.ago

    update_columns(column => Time.current)
  end
end
