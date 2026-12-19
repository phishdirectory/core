# frozen_string_literal: true

# Loads the MCP skills at boot when code does not reload (McpTools::Skills).
# A skill that does not load stops the boot, so a deploy fails before it
# takes traffic.
Rails.application.config.after_initialize do
  McpTools::Skills.preload! unless Rails.application.config.enable_reloading
end
