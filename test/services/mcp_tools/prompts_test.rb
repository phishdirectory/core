# frozen_string_literal: true

require "test_helper"

class McpTools::PromptsTest < ActiveSupport::TestCase
  setup do
    @user = create_test_user
  end

  def skill(name) = McpTools::Skills.all.find { |entry| entry.name == name }

  test "one prompt for each skill, with the skill's name and description" do
    prompts = McpTools::Prompts.all

    assert_equal McpTools::Skills.all.map(&:name).sort, prompts.map(&:name_value).sort
    prompts.each do |prompt|
      assert_equal skill(prompt.name_value).frontmatter["description"], prompt.description_value
    end
  end

  test "the prompt title is the first heading of the SKILL.md" do
    prompt = McpTools::Prompts.all.find { |entry| entry.name_value == "check-suspicious-message" }

    assert_equal "Check a suspicious message", prompt.title_value
  end

  test "the prompt gives one user message with the same steps as the SKILL.md" do
    prompt = McpTools::Prompts.all.find { |entry| entry.name_value == "check-suspicious-message" }

    result = prompt.template({}).to_h

    assert_equal 1, result[:messages].size
    message = result[:messages].first
    assert_equal "user", message[:role]
    assert_equal McpTools::Skills.body(skill("check-suspicious-message")).strip, message.dig(:content, :text)
  end

  test "the prompts follow the skills a person can see" do
    Dir.mktmpdir do |root|
      %w[for-everyone for-admins].each do |name|
        FileUtils.mkdir_p(File.join(root, name))
        level = name == "for-admins" ? "admin" : "user"
        phase = name == "for-admins" ? 2 : 1
        File.write(File.join(root, name, "SKILL.md"),
                   "---\nname: #{name}\ndescription: The #{name} task.\nmin_level: #{level}\nphase: #{phase}\n---\n\n# #{name}\n\nSteps.\n")
      end
      skills = McpTools::Skills.load_skills(root)
      admin = create_test_user(access_level: :admin)
      Flipper.enable(McpTools::Scopes::STAFF_FLAG, admin)

      assert_equal %w[for-everyone], McpTools::Prompts.for(@user, skills: skills).map(&:name_value)
      assert_equal %w[for-admins for-everyone], McpTools::Prompts.for(admin, skills: skills).map(&:name_value).sort
    end
  end

  test "prompts/list and prompts/get on the server" do
    server = McpTools::Server.build(user: @user, application: nil, scopes: [ "check" ])

    list = server.handle({ jsonrpc: "2.0", id: 1, method: "prompts/list", params: {} })[:result]
    assert_includes list[:prompts].map { |prompt| prompt[:name] }, "check-suspicious-message"
    assert_equal "private", list[:cacheScope]

    got = server.handle({ jsonrpc: "2.0", id: 2, method: "prompts/get",
                          params: { name: "check-suspicious-message" } })[:result]
    assert_includes got[:messages].first.dig(:content, :text), "pd_check_values"
  end
end
