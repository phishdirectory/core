# frozen_string_literal: true

module McpTools
  # The prompts of the MCP server: one prompt for each skill
  # (McpTools::Skills), built from the same SKILL.md, for clients that show
  # prompts (for example as slash commands) but do not read skills.
  #
  # A prompt has the skill's name and description, the first heading of the
  # body as its title, and one user message: the body of the SKILL.md. It
  # takes no arguments: the person gives the message in the chat.
  module Prompts
    module_function

    def all = build(Skills.all)

    # The prompts of the skills that the person sees (McpTools::Skills.for).
    def for(user, skills: Skills.all) = build(Skills.for(user, skills: skills))

    def build(skills)
      skills.map { |skill| prompt_for(skill) }
    end

    # A prompt reads its SKILL.md once. Without code reloading the prompt is
    # kept for the skill object, which McpTools::Skills.all keeps for the
    # life of the process.
    def prompt_for(skill)
      return define_prompt(skill) if Rails.application.config.enable_reloading

      (@prompts ||= {}.compare_by_identity)[skill] ||= define_prompt(skill)
    end

    def define_prompt(skill)
      text = Skills.body(skill).strip
      message = MCP::Prompt::Message.new(role: "user", content: MCP::Content::Text.new(text))
      result = MCP::Prompt::Result.new(description: skill.frontmatter["description"], messages: [ message ])

      MCP::Prompt.define(
        name: skill.name,
        title: text[/^# (.+)$/, 1] || skill.name.humanize,
        description: skill.frontmatter["description"]
      ) { |_args, server_context: nil| result }
    end
  end
end
