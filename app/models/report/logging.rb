# frozen_string_literal: true

module Report
  # Tags every log line with the class that wrote it. Needs a #logger.
  module Logging
    private

    def log_info(message)
      logger.info("[#{log_tag}] #{message}")
    end

    def log_debug(message)
      logger.debug("[#{log_tag}] #{message}")
    end

    def log_warn(message, error = nil)
      logger.warn("[#{log_tag}] #{[ message, error&.message ].compact.join(': ')}")
    end

    def log_error(message, error = nil)
      logger.error("[#{log_tag}] #{[ message, error&.message ].compact.join(': ')}")
    end

    def log_tag
      self.class.name
    end
  end
end
