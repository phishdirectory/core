# frozen_string_literal: true

require "test_helper"

class McpTools::SkillsTest < ActiveSupport::TestCase
  def write_skill(root, name, min_level: "user", phase: nil, body: "# #{name}\n\nCall `pd_check_value`.\n")
    directory = File.join(root, name)
    FileUtils.mkdir_p(directory)
    front = [ "name: #{name}", "description: The #{name} task." ]
    front << "min_level: #{min_level}" if min_level
    front << "phase: #{phase}" if phase
    File.write(File.join(directory, "SKILL.md"), "---\n#{front.join("\n")}\n---\n\n#{body}")
  end

  def with_skills(&block)
    Dir.mktmpdir do |root|
      write_skill(root, "for-everyone")
      write_skill(root, "for-reviewers", min_level: "trusted", phase: 2)
      write_skill(root, "for-admins", min_level: "admin", phase: 2)
      block.call(McpTools::Skills.load_skills(root))
    end
  end

  def names(skills) = skills.map(&:name).sort

  test "loads one skill for each directory in app/mcp_skills" do
    directories = McpTools::Skills::DIRECTORY.children.select(&:directory?).map { |path| path.basename.to_s }

    assert_equal directories.sort, names(McpTools::Skills.all)
    assert_includes directories, "check-suspicious-message"
  end

  # A code span in a SKILL.md is a tool name and nothing else, so a renamed
  # tool fails here.
  test "every code span is a tool name" do
    McpTools::Skills.all.each do |skill|
      spans = McpTools::Skills.body(skill).scan(/`([^`]+)`/).flatten.uniq

      assert_not_empty spans, skill.name
      assert_empty spans - McpTools.names, "#{skill.name} names tools that do not exist"
    end
  end

  test "check-suspicious-message is for every person and names the check tools" do
    skill = McpTools::Skills.all.find { |entry| entry.name == "check-suspicious-message" }

    assert_equal "user", skill.frontmatter["min_level"]
    body = McpTools::Skills.body(skill)
    %w[pd_check_values pd_get_verdict].each { |tool| assert_includes body, "`#{tool}`" }
  end

  test "process-review-queue is for trusted reviewers in phase 2 and names the review tools" do
    skill = McpTools::Skills.all.find { |entry| entry.name == "process-review-queue" }

    assert skill, "process-review-queue is missing"
    assert_equal "trusted", skill.frontmatter["min_level"]
    assert_equal 2, skill.frontmatter["phase"]
    body = McpTools::Skills.body(skill)
    %w[pd_get_next_review pd_classify_review pd_mark_review_clean pd_skip_review].each { |tool| assert_includes body, "`#{tool}`" }
    assert_match(/do not call `pd_check_value`/i, body)
  end

  test "triage-report-cases is for admins in phase 2 and names the case tools" do
    skill = McpTools::Skills.all.find { |entry| entry.name == "triage-report-cases" }

    assert skill, "triage-report-cases is missing"
    assert_equal "admin", skill.frontmatter["min_level"]
    assert_equal 2, skill.frontmatter["phase"]
    body = McpTools::Skills.body(skill)
    %w[pd_search_cases pd_get_case pd_escalate_case pd_resolve_case pd_retry_submission].each do |tool|
      assert_includes body, "`#{tool}`"
    end
    assert_includes body, "untrusted_content"
  end

  # Every tool is a step of at least one task, so an agent finds it from a
  # skill. A new tool without a skill fails here.
  test "every tool is named by a skill, except pd_feedback, which the server instructions name" do
    named = McpTools::Skills.all.flat_map { |skill| McpTools::Skills.body(skill).scan(/`([^`]+)`/).flatten }.uniq

    assert_empty McpTools.names - named - %w[pd_feedback], "tools that no skill names"
  end

  test "manage-protections and tune-iok-indicators are for admins in phase 2 and name their tools" do
    {
      "manage-protections" => %w[pd_get_verdict pd_search_protections pd_add_protection pd_remove_protection],
      "tune-iok-indicators" => %w[pd_get_verdict pd_search_iok_indicators pd_update_iok_indicator]
    }.each do |name, tools|
      skill = McpTools::Skills.all.find { |entry| entry.name == name }

      assert skill, "#{name} is missing"
      assert_equal "admin", skill.frontmatter["min_level"]
      assert_equal 2, skill.frontmatter["phase"]
      body = McpTools::Skills.body(skill)
      tools.each { |tool| assert_includes body, "`#{tool}`" }
      assert_includes body, "untrusted_content"
    end
  end

  # A protection queues a new check, and the verdict changes when it runs. A
  # domain protection does not change URL verdicts. An agent that promised
  # more would tell the admin that the protection failed.
  test "manage-protections and pd_add_protection say when and where the verdict changes" do
    body = McpTools::Skills.body(McpTools::Skills.all.find { |entry| entry.name == "manage-protections" })

    assert_includes body, "queues a new check"
    assert_includes body, "each URL keeps its own verdict"
    assert_includes McpTools::AddProtection.description_value, "queues a new check"
    assert_includes McpTools::AddProtection.description_value, "a URL keeps its own verdict"
  end

  test "every skill has a level that exists and a phase of 1 or 2" do
    McpTools::Skills.all.each do |skill|
      assert_includes AccessLevel::NAMES, skill.frontmatter.fetch("min_level"), skill.name
      assert_includes [ 1, 2 ], skill.frontmatter.fetch("phase", 1), skill.name
    end
  end

  test "filters by account level, with the staff flag on" do
    with_skills do |skills|
      levels = %i[user trusted admin].to_h do |level|
        user = create_test_user(access_level: level)
        Flipper.enable(McpTools::Scopes::STAFF_FLAG, user)
        [ level, names(McpTools::Skills.for(user, skills: skills)) ]
      end

      assert_equal %w[for-everyone], levels[:user]
      assert_equal %w[for-everyone for-reviewers], levels[:trusted]
      assert_equal %w[for-admins for-everyone for-reviewers], levels[:admin]
    end
  end

  test "a phase 2 skill needs the staff flag" do
    with_skills do |skills|
      admin = create_test_user(access_level: :admin)

      assert_equal %w[for-everyone], names(McpTools::Skills.for(admin, skills: skills))
    end
  end

  test "a skill with an unknown level stops the load" do
    Dir.mktmpdir do |root|
      write_skill(root, "bad-level", min_level: "wizard")

      error = assert_raises(ArgumentError) { McpTools::Skills.load_skills(root) }
      assert_includes error.message, "bad-level"
    end
  end

  test "body is the text after the front matter" do
    with_skills do |skills|
      skill = skills.find { |entry| entry.name == "for-everyone" }

      assert_equal "# for-everyone\n\nCall `pd_check_value`.\n", McpTools::Skills.body(skill)
    end
  end
end
