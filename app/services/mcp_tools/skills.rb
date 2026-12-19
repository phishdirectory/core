# frozen_string_literal: true

module McpTools
  # The skills of the MCP server: the Skills extension (SEP-2640,
  # io.modelcontextprotocol/skills). Each directory in app/mcp_skills/ is one
  # task with one SKILL.md. The server serves the file as a skill:// resource
  # and lists its SHA-256 digest, and McpTools::Prompts builds a prompt with
  # the same steps from the same file, for clients without skills.
  #
  # The front matter of a SKILL.md has, next to name and description:
  #
  #   min_level: user    the lowest account level (AccessLevel) that sees it
  #   phase: 2           optional, 1 by default. A phase 2 skill also needs
  #                      the mcp_staff_tools flag, as the staff tools do.
  #
  # In the body, a code span (`pd_check_value`) is a tool name and nothing else.
  # test/services/mcp_tools/skills_test.rb checks it.
  module Skills
    DIRECTORY = Rails.root.join("app/mcp_skills")

    PHASES = [ 1, 2 ].freeze

    FRONT_MATTER = /\A---\r?\n.*?\r?\n---\r?\n/m

    module_function

    # The SDK reads the files and records their inodes. A file that changes
    # after that answers -32603, so with code reloading on (development) the
    # skills are read again for each request.
    def all
      return load_skills if Rails.application.config.enable_reloading

      @all ||= load_skills
    end

    # The skills under root, checked. Raises ArgumentError for a skill that
    # the SDK refuses, or with a min_level or phase that does not exist.
    def load_skills(root = DIRECTORY)
      MCP::Skill.from_directory(root.to_s).each do |skill|
        level = skill.frontmatter["min_level"]
        unless AccessLevel::NAMES.include?(level)
          raise ArgumentError, "Skill #{skill.name}: min_level must be one of #{AccessLevel::NAMES.join(', ')}."
        end
        unless PHASES.include?(skill.frontmatter.fetch("phase", 1))
          raise ArgumentError, "Skill #{skill.name}: phase must be 1 or 2."
        end
      end
    end

    # The skills that the person sees: their level is at or above the
    # skill's min_level, and the skill's phase is on for them. This is the
    # rule of McpTools.for.
    def for(user, skills: all)
      staff_tools = nil
      skills.select do |skill|
        next false unless user.at_least?(skill.frontmatter["min_level"])
        next true if skill.frontmatter.fetch("phase", 1) == 1

        staff_tools = Flipper.enabled?(Scopes::STAFF_FLAG, user) if staff_tools.nil?
        staff_tools
      end
    end

    # The text of the SKILL.md after the front matter.
    def body(skill)
      text = MCP::Skill.read_file([ skill ], skill.uri).first[:text]
      text.sub(FRONT_MATTER, "").sub(/\A\s*\n/, "")
    end

    # Without code reloading, the skills load at boot
    # (config/initializers/mcp_skills.rb). A skill that does not load then
    # stops the boot, so a bad deploy fails before it takes traffic.
    def preload! = all
  end
end
