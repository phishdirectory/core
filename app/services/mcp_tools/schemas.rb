# frozen_string_literal: true

module McpTools
  # JSON Schemas for the structured results of the MCP tools (each tool's
  # output_schema). Clients use them to check and read a result. The MCP spec
  # says that a result must conform to the schema of its tool.
  #
  # test/services/mcp_tools/output_schemas_test.rb calls every tool and
  # checks the result against its schema. When a result changes, change its
  # schema in the same commit.
  #
  # Rules: a key that can hold null is nullable, `required` lists only the
  # keys that are always present, and objects take more keys, so a new field
  # does not break a client.
  module Schemas
    # An object schema. Every key is required, except the optional ones.
    def self.object(properties = {}, optional: [], **more)
      properties = properties.merge(more)
      { type: "object", properties: properties, required: (properties.keys - optional).map(&:to_s) }
    end

    # The schema, or null. An enum gets null as a value too, because a
    # value outside the enum fails the check even when the type allows it.
    def self.nullable(schema)
      schema = schema.merge(type: [ *Array(schema[:type]), "null" ])
      schema[:enum] ? schema.merge(enum: [ *schema[:enum], nil ]) : schema
    end

    def self.array(items) = { type: "array", items: items }

    STRING    = { type: "string" }.freeze
    INTEGER   = { type: "integer" }.freeze
    NUMBER    = { type: "number" }.freeze
    BOOLEAN   = { type: "boolean" }.freeze
    DATE_TIME = { type: "string", format: "date-time" }.freeze
    KIND      = { type: "string", enum: McpTools::KINDS }.freeze

    # One service that weighed in on a verdict (Verdict#source_entries).
    SOURCE_ENTRY = object(
      service: nullable(STRING),
      verdict: nullable(STRING),
      confidence: nullable(NUMBER),
      evidence_url: nullable(STRING)
    ).freeze

    # One IOK rule that matched the page (Iok::Indicator#to_match_summary).
    # The text of the rule comes from the community corpus, so it is in
    # untrusted_content.
    IOK_MATCH = object(
      slug: STRING,
      severity: nullable(STRING),
      untrusted_content: object(
        title: nullable(STRING),
        tags: array(STRING),
        reference_urls: array(STRING)
      )
    ).freeze

    # Why a record has its verdict (McpTools::GetVerdict).
    VERDICT = object(
      verdict_id: STRING,
      value: STRING,
      kind: KIND,
      classification: STRING,
      confidence: nullable(NUMBER),
      checked_at: nullable(DATE_TIME),
      sources: array(SOURCE_ENTRY),
      iok_matches: nullable(array(IOK_MATCH)),
      protection: nullable(object(protection_id: STRING, reason: nullable(STRING))),
      trusted_source: nullable(STRING)
    ).freeze
  end
end
