# frozen_string_literal: true

module McpTools
  # pd_check_value: checks one value, as GET /api/v1/<kind>/check does.
  #
  # The tool does not wait for the vendors. It returns the stored verdict at
  # once. When the verdict was missing or stale, it queues a check and says
  # check_status "running" with retry_after_seconds.
  class Check < BaseTool
    RETRY_AFTER_SECONDS = 30

    # The fields of Phish::Observable#as_api_json for every kind, and the
    # fields that this tool adds.
    RESULT = Schemas.object(
      {
        kind: Schemas::KIND,
        check_status: { type: "string", enum: %w[done running] },
        retry_after_seconds: Schemas.nullable(Schemas::INTEGER),
        id: Schemas::STRING,
        verdict: Schemas::STRING,
        confidence: Schemas.nullable(Schemas::NUMBER),
        scam_category: Schemas.nullable(Schemas::STRING),
        scam_subcategory: Schemas.nullable(Schemas::STRING),
        verdict_id: Schemas.nullable(Schemas::STRING),
        last_checked: Schemas.nullable(Schemas::DATE_TIME),
        created_at: Schemas::DATE_TIME,
        # The observed value: one of these, by kind.
        domain: Schemas.nullable(Schemas::STRING),
        url: Schemas::STRING,
        email: Schemas::STRING,
        phone_number: Schemas::STRING,
        # Domain
        active: Schemas.nullable(Schemas::BOOLEAN),
        active_checked_at: Schemas.nullable(Schemas::DATE_TIME),
        # URL
        was_shortened: Schemas.nullable(Schemas::BOOLEAN),
        expanded_url: Schemas.nullable(Schemas::STRING),
        # Email
        disposable: Schemas.nullable(Schemas::BOOLEAN),
        free_provider: Schemas.nullable(Schemas::BOOLEAN),
        deliverable: Schemas.nullable(Schemas::BOOLEAN),
        valid_mx: Schemas.nullable(Schemas::BOOLEAN),
        reputation_score: Schemas.nullable(Schemas::NUMBER),
        # Phone number
        phone_type: Schemas.nullable(Schemas::STRING),
        country_code: Schemas.nullable(Schemas::STRING),
        carrier: Schemas.nullable(Schemas::STRING)
      },
      optional: %i[domain url email phone_number active active_checked_at was_shortened expanded_url disposable
                   free_provider deliverable valid_mx reputation_score phone_type country_code carrier]
    ).freeze

    KIND_INPUT = {
      type: "string",
      enum: McpTools::KINDS,
      description: "Leave it out to detect the kind: a value with a scheme or a path is a url, a value with @ " \
                   "is an email, +digits is a phone_number, anything else is a domain."
    }.freeze

    tool_name "pd_check_value"
    title "Check a value"
    description "Checks one link, domain, email address or phone number against phish.directory and returns " \
                "its verdict (phishing, suspicious, clean, unknown or protected). Use it when a person asks if " \
                "something is safe or a scam. For more than one value, call pd_check_values once. For the reasons " \
                "behind a verdict, call pd_get_verdict. The tool does not wait for a new check: when " \
                "check_status is running, the verdict can change, so call again after retry_after_seconds."
    input_schema(
      properties: {
        value: { type: "string", description: "The link, domain, email address or phone number (E.164, +14155550100)." },
        kind: KIND_INPUT
      },
      required: [ "value" ]
    )
    output_schema RESULT
    annotations(read_only_hint: false, destructive_hint: false, idempotent_hint: true, open_world_hint: true)
    requires_scope "check"
    min_level :user

    # The result for one record, which observe just saw. A record that was
    # stale before observe is still stale: observe does not check it.
    def self.result_for(kind, record)
      running = record.stale?
      record.as_api_json.merge(
        kind: kind,
        check_status: running ? "running" : "done",
        retry_after_seconds: running ? RETRY_AFTER_SECONDS : nil
      )
    end

    def perform(value:, kind: nil)
      kind, value = kind_and_value(value, kind)
      self.class.result_for(kind, kind_model(kind).observe(value))
    end
  end
end
