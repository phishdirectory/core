# frozen_string_literal: true

require "test_helper"
require Rails.root.join("db/migrate/20261219230000_enable_mcp_features")

# The launch turns the MCP server and the staff tools on for everyone. The
# flags stay in /admin/flipper as kill switches. The test database comes
# from db/schema.rb, so this migration does not run there by itself.
class EnableMcpFeaturesTest < ActiveSupport::TestCase
  FLAGS = [ :mcp_server, McpTools::Scopes::STAFF_FLAG ].freeze

  def migrate(direction = :up)
    ActiveRecord::Migration.suppress_messages { EnableMcpFeatures.new.public_send(direction) }
  end

  test "the test database starts with both flags off" do
    FLAGS.each { |flag| assert_not Flipper.enabled?(flag), flag }
  end

  test "up turns both flags on for every account" do
    migrate

    user = create_test_user
    FLAGS.each do |flag|
      assert Flipper.enabled?(flag), flag
      assert Flipper.enabled?(flag, user), flag
    end
  end

  test "up works when the flags exist already, also when one is on for one account" do
    owner = create_test_user(access_level: :admin)
    Flipper.add(:mcp_server)
    Flipper.enable(McpTools::Scopes::STAFF_FLAG, owner)

    migrate
    migrate

    FLAGS.each { |flag| assert Flipper.enabled?(flag), flag }
  end

  test "down turns both flags off for everyone" do
    migrate

    migrate(:down)

    user = create_test_user
    FLAGS.each do |flag|
      assert_not Flipper.enabled?(flag), flag
      assert_not Flipper.enabled?(flag, user), flag
    end
  end
end
