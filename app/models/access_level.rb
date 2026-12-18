# frozen_string_literal: true

# The ranked ladder of access levels. Users carry one globally, and
# UserServiceRole carries one per service. Every comparison of levels goes
# through here, so the order is written down once.
class AccessLevel
  include Comparable

  NAMES = %w[user trusted admin superadmin owner].freeze

  attr_reader :name

  def self.[](name)
    LEVELS.fetch(name.to_s) { raise ArgumentError, "Unknown access level: #{name.inspect}" }
  end

  def self.lowest
    self[NAMES.first]
  end

  def initialize(name)
    @name = name
  end

  def rank
    NAMES.index(name)
  end

  def <=>(other)
    other_rank = LEVELS[other.to_s]&.rank
    rank <=> other_rank if other_rank
  end

  def at_least?(other)
    self >= other
  end

  # Admins manage the levels below their own. Superadmins and owners also
  # manage their peers, so two superadmins can act on each other.
  def manages?(other)
    return false unless at_least?(:admin)

    other < self || (at_least?(:superadmin) && other == self)
  end

  def to_s
    name
  end

  LEVELS = NAMES.to_h { |name| [ name, new(name).freeze ] }.freeze
  private_class_method :new
end
