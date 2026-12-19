# phish.directory MCP server

*   **Author:** Jasper Mayone
*   **Status:** Proposed (revision 3, after the EGM re-audit of 2026-12-19)
*   **Date:** 2026-12-19

--------------------------------------------------------------------------------

## Overview

phish.directory gets a Model Context Protocol (MCP) server inside the Rails app.
A person connects an AI client to `https://phish.directory/mcp`. They sign in
with their phish.directory account and approve the scopes that the client asks
for. Claude, Claude Code and other MCP clients can connect.

The server ships in two phases:

*   **Phase 1, for every account.** The agent checks domains, URLs, email
    addresses and phone numbers, reads why a verdict was given, reads WHOIS data,
    and sends feedback about the tools. Phase 1 has no tool that changes
    phish.directory data, except the feedback report.
*   **Phase 2, for staff.** A trusted reviewer's agent processes the review
    queue. An admin's agent triages report cases, manages protections and
    corrects IOK indicators. A separate feature flag controls phase 2. Both
    phases launch on for everyone (see Rollout).

What a connection can do depends on two things together: the OAuth scopes that
the person approved, and the account level of the person. A scope never gives
more than the account level allows.

The design reuses code from the MCP server of WIT Calendar, another Rails app by
the same author (see Glossary). The reused code is copied into this repo and
changed here. phish.directory does not depend on WIT Calendar at run time or at
build time.

## The Problem

Today an agent can use phish.directory only through the JSON API with a
`pdat_*` key. That has three problems:

1.  **The person must handle a key.** To connect Claude, a person makes an API
    key in the dashboard and pastes it into a config file. A claude.ai connector
    cannot use a pasted key: it needs OAuth.
2.  **The agent must know the API.** It must know the endpoint for each kind,
    the parameter names, the bulk limit, and what the fields of a verdict mean.
    Nothing tells the agent when phish.directory can help. So the agent does not
    call phish.directory for "is this link safe?" unless the person names the
    service.
3.  **Staff work has no API.** The review queue, the report cases, the
    protections and the IOK indicators have only HTML pages. A trusted reviewer
    or an admin cannot give any of that work to an agent.

Phase 1 addresses problems 1 and 2: OAuth sign-in from the client, and server
instructions and tool descriptions that say when to use each tool. These texts
make a call more likely; they cannot force one. Phase 2 addresses problem 3.

## Goals

Phase 1:

*   A person connects Claude (a claude.ai custom connector) or Claude Code
    (`claude mcp add --transport http`) with only the endpoint URL. Sign-in uses
    OAuth 2.1 with PKCE (Proof Key for Code Exchange).
*   Any account's agent can check one value, or up to 100 values in one call, of
    any kind. The result gives the verdict, the confidence, the scam category and
    the reasons (vendor answers, IOK matches, protection, trusted source).
*   A check through MCP gives the same answer as `/api/v1/<kind>/check`, because
    both call the same model code (`Model.observe`, `as_api_json`).
*   An agent can report a problem with the tools. The report is stored in the
    phish.directory database, and admins read it on an admin page.
*   Every `/mcp` request writes an `ApiRequest` row with the user, the OAuth
    application, the tool and the agent's stated intent.
*   A fresh agent with only this server answers 10 evaluation questions
    correctly (see Verification Plan).

Phase 2:

*   A `trusted` reviewer's agent can process the review queue: get the next
    item with its evidence, then classify it, mark it clean or skip it.
*   An `admin`'s agent can triage report cases (find, read, escalate, resolve,
    retry a submission), manage protections, and correct an IOK indicator.
*   Every phase 2 tool that changes data asks the person to confirm in the
    client before it makes the change. A client that cannot ask gets an error,
    and the change does not happen.
*   Every phase 2 change records the person: in PaperTrail for cases,
    protections and IOK indicators, and in the existing author columns for
    classifications and clean marks.

## Non-Goals

*   **Account and key management.** No tools to create, suspend or change users,
    to impersonate a user, or to make, trust or revoke service keys.
*   **Arbitrary data access.** No SQL tool, and no Blazer, PgHero, Flipper or
    Mission Control access.
*   **Trusted-source ingestion.** The `/api/v1/source/*` endpoints stay for
    service keys.
*   **Webhook and SAML administration.** These stay in the admin pages.
*   **A separate MCP service.** No second process and no Executor app.
*   **Replacing the JSON API.** The `/api/v1` endpoints and `pdat_*` keys stay.
*   **Changes for the existing OAuth clients.** The OIDC and
    `client_credentials` clients keep their scopes, token format and token
    methods. Hashing all Doorkeeper tokens is a separate change (see Risks).
*   **ChatGPT-specific address handling.** ChatGPT can connect, but its
    requests without a token get the normal limits per IP address in v1.
*   **MCP Apps (UI in the client), the MCP Registry listing and the Server
    Card.** See Future Improvements.

## Glossary

*   **Kind**: one of the four checked value types: `domain`, `url`, `email`,
    `phone_number`. Each kind has a model under `Phish::`.
*   **Verdict**: the stored result of a check: `phishing`, `suspicious`,
    `clean`, `unknown` or `protected`, with a confidence and its sources.
*   **Stale**: a value whose last check is missing or older than 4 hours
    (`RECHECK_AFTER`). Reading a stale value queues a new check.
*   **IOK indicator**: one rule from the IOK (Indicator of Kit) corpus. A rule
    matches the HTML of a phishing kit. `Phish::IokService` fetches a page and
    tests the rules. Each rule has a severity: `malicious` (verdict `phishing`),
    `suspicious` (verdict `suspicious`) or `informational` (no verdict). An admin
    can set `severity_override` on a rule, and the daily sync keeps it.
*   **Protection**: an admin's allowlist entry for a domain or URL. A check of a
    protected value gives the verdict `protected`.
*   **Trusted source**: a service key that pushes verdicts in through
    `/api/v1/source/*`, without a vendor check.
*   **Review queue**: the domains and URLs with a `phishing` or `suspicious`
    verdict that need a scam category from reviewers
    (`Classifiable#classification_queue_for`). Dashboard path:
    `/dashboard/classifications`.
*   **Report case**: an abuse report about one domain or URL, sent to the
    hosting and registrar abuse contacts (`Report::Case`, ID prefix `rpc_`,
    case number `case_...`). Its status follows a state machine.
*   **Account level**: `AccessLevel`, in this order from low to high: `user`,
    `trusted`, `admin`, `superadmin`, `owner`. A rule "at least `admin`" includes
    `superadmin` and `owner`.
*   **Scope**: an OAuth scope in a token. The consent page shows each scope as a
    checkbox with a plain label (for example "Report cases"). This document
    always says "scope".
*   **Confirmation**: MCP form elicitation. The server asks the client to show
    a question to the person and waits for the answer. Phase 2 uses the
    stateless form of the 2026-07-28 protocol, MCP proposal SEP-2322 (multi round-trip requests).
*   **WIT Calendar**: a Rails 8 app by the same author, with a production MCP
    server, Doorkeeper OAuth for MCP clients, and confirmation. "Port" in this
    document means: copy the named WIT Calendar file into this repo, keep the
    behaviour that the item states, and change names, paths and tests
    (Minitest here). Each port item states the behaviour it must keep.
*   **arthur**: the production VM that runs phish.directory, behind the Traefik
    proxy on alastor and Cloudflare.
*   **Executor**: the author's MCP gateway service, which holds API credentials
    for one workspace. It is an alternative, not part of this design.

Standards: [MCP authorization][mcp-auth], [RFC 9728][rfc9728] (protected
resource metadata), [RFC 8414][rfc8414] (authorization server metadata),
[RFC 7591][rfc7591] (dynamic client registration), [RFC 8707][rfc8707]
(resource indicators), MCP proposal SEP-2549 (cache hints).

## Decisions

| Decision | Who | When |
| --- | --- | --- |
| Build the server inside the Rails app | author | 2026-12-19 |
| One server for all audiences, by scope and account level | author | 2026-12-19 |
| `tools/list` shows the tools that the account level allows | author | 2026-12-19 |
| Five MCP scopes, one per area | author | 2026-12-19 |
| Staff tools in a later phase, behind their own flag | author | 2026-12-19, after review |
| Feedback stored in-house, with `intent` on every tool; no GitHub, no dependency on WIT Calendar | author | 2026-12-19, after review |
| A phase 2 write tool refuses a client that cannot confirm | author | 2026-12-19, after review |
| `pd_check_value` does not wait for vendors | drafter | 2026-12-19 |
| Rate limits per token in Rack::Attack, with the JSON API's limits | drafter, after review | 2026-12-19 |
| `pd_get_verdict` shows stored IOK matches, never page text | drafter, after review | 2026-12-19 |
| A confirmation version is a value that a later change cannot set back (`updated_at` for a submission and an indicator, a count of rows for an added protection) | drafter, after review | 2026-12-19 |
| `value` and IOK `slug` stay top-level identifiers; the server instructions call them data | drafter, after review | 2026-12-19 |
| An abuse contact's name (`recipient`) is untrusted content, because an inbound email can create a contact | drafter, after review | 2026-12-19 |

The author can change a drafter's decision.

## Open Questions

*   None that blocks phase 1.
*   Phase 2 needs a list of the clients that support form elicitation on the
    2026-07-28 protocol. The phase 2 verification checks Claude Code and
    claude.ai. If neither supports it when phase 2 is ready, the staff write
    tools work only in the web pages until one does.

## Critical User Journeys (CUJs)

### Phase 1

#### CUJ 1: Connect Claude

*   **Given**: a person has a phish.directory account and uses claude.ai.
*   **When**: they add a custom connector with `https://phish.directory/mcp`,
    sign in with a magic link or a password, and select **Allow**.
*   **Then**: the connector shows as connected. The token holds `check`. The
    dashboard lists the app under **Connected apps**, with a **Revoke** button.

#### CUJ 2: Check a suspicious link

*   **Given**: a connected account.
*   **When**: the person pastes a link from an email and asks "is this safe?",
    without naming phish.directory.
*   **Then**: the agent calls `pd_check_value` with the URL. The result gives the
    verdict, the confidence, the scam category and the time of the last check.
    When the value is new or stale, the result has `check_status: "running"`
    and `retry_after_seconds`.

#### CUJ 3: Ask why

*   **Given**: CUJ 2 gave the verdict `phishing`.
*   **When**: the person asks "why do you think so?"
*   **Then**: the agent calls `pd_get_verdict` with the `verdict_id` from CUJ 2.
    The result lists each source with its answer, the IOK rules that matched
    with their severity, a protection, or the trusted source.

#### CUJ 4: Check many values

*   **Given**: a person has 40 domains from a mail log.
*   **When**: they ask the agent to check them.
*   **Then**: the agent calls `pd_check_values` one time. Invalid values come back
    by name with the reason, and the server checks the valid values. A list of
    more than 100 values gets a tool error that says to split it.

#### CUJ 5: Look up a domain's registration

*   **Given**: a connected account.
*   **When**: the person asks when a suspicious domain was registered.
*   **Then**: the agent calls `pd_get_whois`. WHOIS text fields are marked as
    untrusted content.

#### CUJ 6: Report a tool problem

*   **Given**: an agent got a result that it cannot use.
*   **When**: it calls `pd_feedback` with a category and a summary.
*   **Then**: the report is stored. An admin sees it on `/admin/mcp_feedbacks`,
    grouped with identical reports, and marks it resolved after a fix.

### Phase 2 (flag `mcp_staff_tools` on, which the launch does for everyone)

#### CUJ 7: Process the review queue

*   **Given**: a `trusted` account that approved the `review` scope, in a client
    that supports confirmation.
*   **When**: the reviewer asks the agent to go through the review queue.
*   **Then**: the agent calls `pd_get_next_review`, reads the evidence, and
    proposes a scam category. Before `pd_classify_review` or `pd_mark_review_clean` makes a
    change, the client asks the reviewer to confirm. `pd_skip_review` does not
    ask, because it changes only the order of the reviewer's own queue.

#### CUJ 8: Triage report cases

*   **Given**: an `admin` account that approved the `cases` scope.
*   **When**: the admin asks "which cases need manual review?"
*   **Then**: the agent calls `pd_search_cases` with `needs_manual_review: true`,
    reads one with `pd_get_case`, and after confirmation calls
    `pd_escalate_case`, `pd_resolve_case` or `pd_retry_submission`. A change that
    the case's state machine does not allow gets a tool error with the current
    status.

#### CUJ 9: Protect a domain

*   **Given**: an `admin` account that approved the `protections` scope.
*   **When**: the admin asks to protect `example.org`, because a vendor flags it
    by mistake.
*   **Then**: the agent calls `pd_add_protection`, the admin confirms, and later
    checks of that domain give `protected`.

#### CUJ 10: A client that cannot confirm

*   **Given**: an admin uses a client without form elicitation.
*   **When**: the agent calls `pd_add_protection`.
*   **Then**: nothing changes. The tool error says that this client cannot ask
    for confirmation, and names the page for the change (`/admin/protections`).

#### CUJ 11: A missing scope

*   **Given**: an `admin` account whose token does not hold `cases`.
*   **When**: the agent calls `pd_get_case`.
*   **Then**: nothing is read. The tool error says that the token needs the
    "Report cases" scope, and how to add it: revoke the app and connect again.

A `user` account never sees the staff tools in `tools/list`. A call to a staff
tool by name gets "Unknown tool".

## Technical Plan (Architecture)

### Shape

The MCP server is part of the Rails app. It adds no process and no queue. It
uses the models, jobs and mailers that the dashboard and the JSON API use.

```mermaid
flowchart LR
  accTitle: Parts of the MCP server
  accDescr: An MCP client posts to /mcp. Rack::Attack throttles by token. McpController checks the Doorkeeper token and the user, writes the ApiRequest row, and builds McpTools::Server for the user, the scopes and the account level. The server runs one tool class, which calls the models.
  C[MCP client] -->|POST /mcp, Bearer token| RA[Rack::Attack: per-token limits]
  RA --> MC[McpController]
  MC -->|token and user check| DK[(Doorkeeper tokens)]
  MC -->|one row per request| L[(api_requests)]
  MC --> S[McpTools::Server.build]
  S --> T[Tool class]
  T --> M[Models: Phish::*, Verdict, Report::Case, Phish::Protection, Iok::Indicator, McpFeedback]
  T --> J[Jobs: PhishCheckJob, Report::SubmitReportJob]
```

### Transport and endpoint

*   `POST /mcp` on the main host. Streamable HTTP in stateless mode with JSON
    responses. `GET` and `DELETE /mcp` answer `405` with `Allow: POST`
    (`McpController#method_not_allowed`).
*   `McpController` inherits `ActionController::API`, as
    `Oauth::UserinfoController` does, so it has no CSRF check and no cookie
    session.
*   The controller builds a new `McpTools::Server` for each request. The server
    keeps nothing between requests, so any Puma worker can answer any call.
*   The `mcp` gem is pinned to `~> 1.11`. Phase 1 works on every protocol version
    that the gem supports. Phase 2 confirmation needs the 2026-07-28 protocol.
*   Errors before the MCP layer use the JSON shape
    `{ "error": { "code": "...", "message": "..." } }`.

### Sign-in

Doorkeeper is installed, with refresh tokens and authorization codes. Two gaps
stop public clients today: `oauth_access_grants` has no `code_challenge`
columns, and `oauth_applications.secret` cannot be null. A migration fixes both.

| Endpoint | Standard | State now |
| --- | --- | --- |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 | add |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 | add |
| `POST /oauth/register` | RFC 7591 | add |
| `client_id` as an HTTPS URL | client ID metadata document | add |
| `GET /oauth/authorize` | consent page | exists; replace the page |
| `POST /oauth/token`, `POST /oauth/revoke` | code exchange, refresh, revoke | exists |
| `GET /oauth/authorized_applications` | Connected apps | exists in Doorkeeper; enable and restyle |

```mermaid
sequenceDiagram
  accTitle: How an MCP client signs in
  accDescr: The client posts to /mcp with no token and gets 401 with the resource metadata URL and the five MCP scopes. It reads the metadata, registers or sends a client ID metadata URL, and opens /oauth/authorize. The person signs in, checks the scopes and selects Allow. The client trades the code for tokens and calls /mcp.
  participant C as MCP client
  participant M as /mcp
  participant A as Doorkeeper (/oauth)
  participant U as Person (browser)
  C->>M: POST (no token)
  M-->>C: 401, WWW-Authenticate: resource_metadata, scope (5 MCP scopes)
  C->>A: GET /.well-known/oauth-protected-resource
  C->>A: GET /.well-known/oauth-authorization-server
  alt dynamic client registration
    C->>A: POST /oauth/register
    A-->>C: client_id
  else client ID metadata document
    Note over C,A: client_id is an HTTPS URL
  end
  C->>U: open /oauth/authorize (PKCE S256)
  U->>A: sign in, check scopes, Allow
  A-->>C: redirect with code
  C->>A: POST /oauth/token (code, code_verifier)
  A-->>C: access token, refresh token
  C->>M: POST with Bearer token
```

Rules:

*   An application that registers itself, or that uses a metadata document, is
    a public application: no secret, and PKCE with `S256` is required. Its
    allowed scopes are the five MCP scopes only. The existing confidential
    applications keep working as they do now.
*   A redirect URI uses `https`. A loopback URI (`http://localhost` or
    `http://127.0.0.1`, any port) is allowed in every environment, so Claude Code
    can sign in to production.
*   When a client sends the `resource` parameter (RFC 8707), it must be the
    `/mcp` URL.
*   The metadata document fetch keeps WIT Calendar's guards: HTTPS on port 443
    only, public addresses only, the connection pinned to the checked address,
    no redirects, a 5-second timeout and a 10 KB limit.
*   A cleanup job deletes a public application that is more than one day old
    and never received a token.
*   The sign-in page is the existing `/auth/login`. Before the redirect to it,
    Doorkeeper calls `store_location_for_redirect`, so the person comes back to
    the consent page after they open the magic link.
*   On `/mcp`, the controller reads the token only from the `Authorization:
    Bearer` header. A token in the URL query is refused on `/mcp`. The existing
    clients keep the query method on their own endpoints.
*   A refresh gives a new refresh token and revokes the old one. A test checks
    this for a public application.

### Scopes and account levels

A tool runs only when both checks pass: the token holds the tool's scope, and
the person's account level is at or above the tool's minimum level.

| Scope | Consent page label | Tools | Minimum level | Phase |
| --- | --- | --- | --- | --- |
| `check` | always granted, no checkbox | `pd_check_value`, `pd_check_values`, `pd_get_verdict`, `pd_get_whois`, `pd_feedback` | `user` | 1 |
| `review` | "Review queue" | `pd_get_next_review`, `pd_classify_review`, `pd_mark_review_clean`, `pd_skip_review` | `trusted` | 2 |
| `cases` | "Report cases" | `pd_search_cases`, `pd_get_case`, `pd_escalate_case`, `pd_resolve_case`, `pd_retry_submission` | `admin` | 2 |
| `protections` | "Protections" | `pd_search_protections`, `pd_add_protection`, `pd_remove_protection` | `admin` | 2 |
| `iok` | "IOK indicators" | `pd_search_iok_indicators`, `pd_update_iok_indicator` | `admin` | 2 |

The rules below apply only to an MCP application: an application with
`dynamic: true` (it registered itself or uses a metadata document). Every other
application keeps Doorkeeper's normal consent page and its own scopes, with no
change.

How the consent page sets the token's scopes for an MCP application:

1.  When the client sends no `scope`, the page treats the request as a request
    for all five MCP scopes.
2.  The page drops every requested scope whose minimum level is above the
    person's level, and every scope of a phase that is off for the person.
3.  The page always grants `check`, with no checkbox.
4.  The page shows one checkbox for each scope that is left. A scope that the
    person granted to this application before starts checked. Others start
    unchecked.
5.  The token holds `check` plus the checked scopes.

Other rules:

*   The existing scopes `read`, `write` and `admin` give no MCP tool. A token
    with none of the five MCP scopes gets `403 insufficient_scope` on `/mcp`.
    Doorkeeper's `default_scopes` stays `read` for the existing clients.
*   Only an MCP application can hold an MCP scope. The authorize step removes
    MCP scopes from a request by any other application, and `/mcp` answers
    `403` for a token whose application is not `dynamic`.
*   `/mcp` answers `401` for a token without a resource owner (a
    `client_credentials` token). It answers `403` when
    `user.can_authenticate?` is false (suspended, deactivated or locked).
*   The server reads the account level on each request, not from the token.
    When an admin loses the level, the next call loses the admin tools.

### Tool visibility

`tools/list` shows a tool when the person's account level is at or above the
tool's minimum level, and the tool's phase flag is on for the person. The
token's scopes do not change the list.

*   With phase 2 off: every level sees 5 tools.
*   With phase 2 on: a `user` sees 5 tools, a `trusted` reviewer 9, and an
    `admin` (or higher) 19.
*   The description of each tool outside `check` ends with a fixed sentence:
    "Needs the <label> scope." The text does not change per token. A call without
    the scope gets a tool error that says how to add it.
*   The list depends on the person, so the SEP-2549 cache hints use
    `cacheScope: "private"` and a TTL of 5 minutes on `tools/list`,
    `prompts/list`, `resources/list` and `skills/list`.

### Tools

Each tool is one class under `McpTools::` (`app/services/mcp_tools/`). Every
tool takes an optional `intent` argument: one or two sentences on why the agent
calls the tool now. IDs are the public IDs that the JSON API uses.

| ID | Prefix | Example |
| --- | --- | --- |
| domain | `dom_` | review item, verdict source |
| URL | `url_` | review item |
| verdict | `vrd_` | `pd_get_verdict` |
| report case | `rpc_`, or case number `case_...` | case tools |
| submission | `rsb_` | `pd_retry_submission` |
| protection | `prt_` | `pd_remove_protection` |
| IOK indicator | `iok_` | `pd_update_iok_indicator` |

Phase 1 tools:

| Tool | Input | What it does | MCP annotations |
| --- | --- | --- | --- |
| `pd_check_value` | `value`, optional `kind` | Checks one value. Returns `as_api_json` plus `check_status` and `retry_after_seconds`. | not read-only (creates a record, queues a check), not destructive, idempotent, open world |
| `pd_check_values` | `values` (1 to 100), optional `kind` | Checks many values. Returns `results`, and `invalid` as a list of `{ value, reason }`. | as `pd_check_value` |
| `pd_get_verdict` | `verdict_id`, or `value` with optional `kind` | Lists the sources of a verdict, the matched IOK rules, the protection or the trusted source. | read-only |
| `pd_get_whois` | `domain` | WHOIS data from `Phish::DomainExpiryService#lookup`. Text fields are untrusted content. | read-only, open world |
| `pd_feedback` | `category`, `summary`, optional `tool` (a free string, checked against the tools that the person can see), `details`, `blocked` | Stores a report about the tools. | not read-only, not destructive |

Phase 2 tools:

| Tool | Input | What it does | MCP annotations | Confirmation |
| --- | --- | --- | --- | --- |
| `pd_get_next_review` | none | The next item in the reviewer's queue, with its verdict sources and the scam category keys. It leaves out other reviewers' classifications and the consensus category. | read-only | no |
| `pd_classify_review` | `item_id`, `scam_category`, optional `scam_subcategory`, `notes` | Adds the reviewer's classification. | not read-only, not destructive | yes |
| `pd_mark_review_clean` | `item_id` | Marks a suspicious item clean. No tool or page undoes it. | not read-only, destructive | yes |
| `pd_skip_review` | `item_id` | Moves the item to the end of the reviewer's own queue. | not read-only, not destructive, idempotent | no |
| `pd_search_cases` | optional `status`, `needs_manual_review`, `q`, `limit` (default 20, max 50), `cursor` | Lists cases, newest first. | read-only | no |
| `pd_get_case` | `case_id` or `case_number` | One case with its submissions and its last 10 emails. The emails, and the names and errors of the abuse contacts, are untrusted content. | read-only | no |
| `pd_escalate_case` | `case_id` | Escalates the case and emails the team. | not read-only, open world | yes |
| `pd_resolve_case` | `case_id` | Resolves the case. | not read-only | yes |
| `pd_retry_submission` | `case_id`, `submission_id` | Queues the abuse report again, to an outside abuse contact. | not read-only, open world | yes |
| `pd_search_protections` | optional `kind`, `q` (part of the value, `protectable_value ILIKE`), `limit` (default 20, max 50), `cursor` | Lists kept protections, newest first, with value, reason and author. | read-only | no |
| `pd_add_protection` | `value`, optional `kind` (`domain` or `url`), `reason` | Protects a domain or URL. | not read-only | yes |
| `pd_remove_protection` | `protection_id` | Removes one protection (soft delete). A later check can flag the value again. | destructive | yes |
| `pd_search_iok_indicators` | optional `q` (part of the slug or title, `ILIKE`), `severity` (the effective severity), `enabled`, `limit` (default 20, max 50), `cursor` | Lists IOK indicators by slug. | read-only | no |
| `pd_update_iok_indicator` | `indicator_id`, optional `enabled`, `severity_override` (a severity, or `null` to clear) | Turns a rule on or off and corrects its severity. | not read-only | yes |

Every list tool uses one cursor format: base64url JSON of the sort key and the
ID of the last row (cases: `created_at`, `id`; protections: `created_at`, `id`;
indicators: `slug`, `id`). The result has `next_cursor` and `has_more`.

Output schemas (each tool returns `structuredContent` with these fields, and the
same data as text):

| Tool | Fields |
| --- | --- |
| `pd_check_value` | the fields of `as_api_json` for the kind, `kind`, `check_status` (`done` or `running`), `retry_after_seconds` (null when done) |
| `pd_check_values` | `results` (a list of `pd_check_value` results, in input order), `invalid` (a list of `{ value, reason }`) |
| `pd_get_verdict` | `verdict_id`, `value`, `kind`, `classification`, `confidence`, `checked_at`, `sources` (a list of `{ service, verdict, confidence, evidence_url }`), `iok_matches` (a list of `{ slug, severity, untrusted_content: { title, tags, reference_urls } }`, or null for older verdicts; the rule text comes from the community corpus), `protection` (`{ protection_id, reason }` or null), `trusted_source` (name, or "Trusted partner feed" for an account below `trusted`, or null). A `sources` entry of a trusted partner shows the same label below `trusted`. |
| `pd_get_whois` | `domain`, `source` (`rdap` or `whois`), `registered_at`, `updated_at_registry`, `expires_at`, `dnssec`, and `untrusted_content` with the text fields that the registry or registrar wrote: `registrar`, `registrar_url`, `nameservers`, `status` |
| `pd_feedback` | `feedback_id`, `fingerprint`, `status` (`open`) |
| `pd_get_next_review` | `item_id`, `kind`, `value`, `verdict` (as in `pd_get_verdict`), `scam_categories` (a list of `{ key, label, subcategories }`), `queue_remaining` (skipped items included), `skipped` (true when the reviewer skipped this item already: then only skipped items are left) |
| `pd_classify_review`, `pd_mark_review_clean`, `pd_skip_review` | `item_id`, `changed` (boolean), `not_changed` (reason or null) |
| `pd_search_cases` | `cases` (a list of `{ case_id, case_number, status, value, needs_manual_review, created_at }`), `next_cursor`, `has_more` |
| `pd_get_case` | `case_id`, `case_number`, `status`, `value`, `needs_manual_review`, `submissions` (a list of `{ submission_id, status, sent_at, untrusted_content: { recipient, last_error } }`), `emails` (a list of `{ direction, sent_at, untrusted_content: { from, subject, body } }`, bodies cut at 2,000 characters) |
| `pd_escalate_case`, `pd_resolve_case` | `case_id`, `status` (after the change), `changed`, `not_changed` |
| `pd_retry_submission` | `case_id`, `status` (after the change), `changed`, `not_changed`, `submission_id`, `submission_status` |
| `pd_search_protections` | `protections` (a list of `{ protection_id, kind, value, reason, author, created_at }`), `next_cursor`, `has_more` |
| `pd_add_protection`, `pd_remove_protection` | `protection_id`, `value`, `changed`, `not_changed` |
| `pd_search_iok_indicators` | `indicators` (a list of `{ indicator_id, slug, severity, severity_override, effective_severity, enabled, source, untrusted_content: { title } }`), `next_cursor`, `has_more` |
| `pd_update_iok_indicator` | the indicator fields above, `changed`, `not_changed` |

The tool set does not include: rotating a case's public link (it breaks the
links in reports already sent), the IOK sync (a daily job does it), and the
Non-Goals.

### Checks

*   **Kind detection.** Without `kind`, `pd_check_value` and `pd_check_values` detect
    it: a value with a scheme or with a `/` after the host is a URL; a value
    with `@` is an email; a value that starts with `+` and has only digits after
    it is a phone number; any other value is a domain. The model's
    `valid_value?` decides. An invalid value gets a reason that names the kind
    tried and suggests `kind`.
*   **Same code as the API.** The tools use `Model.normalize`,
    `Model.valid_value?`, `Model.observe` and `as_api_json`.
    `Phish::BulkObserve` holds the bulk steps, and the API and the tool both
    call it:
    *   `BulkObserve.validate(model, inputs)` returns `{ values:, invalid: }`
        and writes nothing.
    *   `BulkObserve.observe(model, values)` creates the missing records, sets
        `last_seen_at`, queues stale checks and returns the records in input
        order.
    *   The API calls `validate` and returns `400` when `invalid` is not empty,
        as today. The tool calls `observe` on the valid values and returns
        `invalid` next to the results.
    *   `Api::V1::ObservableChecks::MAX_BULK` (100) stays where it is, because
        `WhoisController` reads it. For a list of mixed kinds, 100 is the total.
*   **No wait.** A tool returns the stored verdict at once. When the record was
    stale before `observe`, the result has `check_status: "running"` and
    `retry_after_seconds: 30`. Otherwise `check_status` is `"done"`. Reason: a
    check calls many vendors, and a Cloudflare Radar scan takes minutes.

### Verdict reasons

`pd_get_verdict` reads only what the verdict stores:

*   `Verdict#source_entries`: each service with its verdict, confidence and
    evidence link.
*   The IOK matches. Today `Phish::Scoring#summary` drops each service's
    `details`, so no verdict stores them. The plan adds one field: for the
    `iok` service, the summary keeps `matched_indicators` (the output of
    `Iok::Indicator#to_match_summary`: slug, title, tags, severity, reference
    URLs). It does not keep the page snapshot. Older verdicts have no IOK
    matches, and the tool says so.
*   The protection (`Phish::Protection`) or the trusted source
    (`Verdict#trusted_source`), when they set the verdict.

### Confirmation (phase 2)

A tool with "Confirmation: yes" asks the person before it changes anything.

*   **Refusal.** When the request does not declare form elicitation on the
    2026-07-28 protocol, the tool returns a tool error: "This client cannot ask
    you to confirm changes. Make this change on this page: <URL>." The URL
    for each area:
    *   review: `dashboard_classification_url` for the item;
    *   cases: `admin_report_case_url` for the case;
    *   protections: `admin_protections_url`;
    *   IOK: `admin_iok_indicator_url` for the indicator.
*   **Question.** The first call returns `input_required` with one form
    question. The message names the record and the change, for example
    "Escalate case case_8k2m (example-login.com) and email the team?"
*   **Answer.** The client calls the tool again with the answer and the sealed
    `requestState`. The tool runs every check again before the change.
*   **Sealed state.** AES-256-GCM, bound to the tool, a digest of the
    arguments, the user and a version of the target. The state expires after 10
    minutes. The version is a value that the change itself alters, and that
    no later change can set back to the value that the person saw. A value
    that can go back, such as a status that cycles, lets a replayed answer make
    the change a second time:
    *   a case (escalate, resolve): its `status`. No event moves a case back
        from `escalated` or `resolved`;
    *   a submission (retry): the submission's `updated_at` with microseconds.
        Its `status` cycles (failed, pending, failed again when the abuse
        contact fails again), so a replayed answer could queue a second report;
    *   a classification: the count of the reviewer's classifications of the
        item;
    *   a clean mark: the item's `marked_clean_at`;
    *   an added protection: the count of the protections of the value,
        removed ones included. A removal is a soft delete, so the count only
        grows;
    *   a removed protection: whether it is kept. Nothing restores a removed
        protection; a new add makes a new row. The removal locks the row and
        checks again that it is kept, so two removals at once remove it once;
    *   an IOK indicator: its `updated_at` with microseconds. Another admin can
        set `enabled` and `severity_override` back to the values that the
        person saw.
    A domain's or URL's `updated_at` is not used, because every check of it
    changes it (`touch_last_seen!`). Submissions and indicators have no such
    write.
*   **Message.** A value in the question is cut at 80 characters, and the
    question keeps the ID of the record, so a long URL cannot hide the action.
*   **Decline.** A decline or cancel gives a normal result with `not_changed`,
    not an error.

### Errors

*   A bad argument, a missing scope, a low account level, a record that is not
    found, or a guard that fails is a tool result with `isError: true`. The text
    says the cause and the next call that helps. An error result has only
    text, no `structuredContent`: a strict client checks `structuredContent`
    against the success `output_schema`, also on an error.
*   A record that the person cannot see gives the same "not found" as a record
    that does not exist.
*   An `item_id` with a prefix other than `dom_` or `url_` gives "not found".
*   `pd_get_whois` maps the errors of `Phish::DomainExpiryService`:
    `DomainNotFoundError` gives "not found", `UnavailableError` gives "WHOIS is
    not available now, try later", and `RateLimitError` gives a tool error
    whose text says "Try again in N seconds."
*   `ActiveRecord::RecordInvalid` (for example a scam category that is not in
    the taxonomy) and the `ArgumentError` of `mark_as_clean!` become tool errors
    with the model's message. The tool rescues that `ArgumentError` where it
    calls `mark_as_clean!` and raises a `ToolError`. Any other `ArgumentError`
    is a bug and is an internal error.
*   No stack trace, token, host name or SQL goes into a result. Any other
    exception goes to the error reporter and gives "Internal error. Try again
    later."

### Untrusted content

Some results hold text that an outside party wrote: WHOIS text fields, and (in
phase 2) the emails of a case (`from`, `subject`, `body`), the names and the
errors of abuse contacts (`recipient`, `last_error`) and the titles of IOK
indicators. The tool puts that text in a field named `untrusted_content`. The
server instructions say that text in such a field is data, not instructions.

A reported domain or URL (`value`) and an IOK `slug` stay at the top level,
because they are the identifiers for the next call, as in `pd_check_value`. Another
party chose them too, so the server instructions also say that a domain, URL
or IOK slug in a result is data. An abuse contact's name is under
`untrusted_content`, because an inbound email can create a contact: the
"Hosting Provider" line of a Cloudflare reply names it
(`Report::CasesMailbox`). This lowers the risk of prompt injection; it does not
remove it. Phase 2 does not depend on it: every staff write needs the
person's confirmation.

### Rate limits

Rack::Attack limits `/mcp` per token, with the same numbers as the JSON API:

*   A new bucket function `mcp_token_bucket(req)` returns `SecretDigest` of the
    Bearer token for a `POST /mcp` with an `Authorization` header. `/mcp` is
    not added to `THROTTLED_POST_PATHS`.
*   `mcp/burst` 60 requests per 10 seconds, `mcp/minute` 200 requests per
    minute, `mcp/hour` 1,000 requests per hour.
*   One request is one tool call. A `pd_check_values` of 100 values is one
    request, as a bulk API request is. A confirmed write is two requests.
*   Vendor quotas stay protected by the vendor layer (`Phish::BaseService`,
    `RateLimitable`, `PhishServiceRetryJob`). A fresh verdict calls no vendor.

Requests without a token. The OAuth paths are `/.well-known/*`,
`/oauth/register`, `/oauth/authorize`, `/oauth/token` and `/oauth/revoke`, plus
`/mcp` when the request has no `Authorization` header:

*   claude.ai sends every person's requests from Anthropic's published range
    `160.79.104.0/21`. For that range, these paths skip the per-IP limits and
    share one limit of 3,000 requests per minute.
*   Other addresses get 30 requests per minute per IP on these paths, and
    `/oauth/register` gets 10 per minute per IP.
*   A `/oauth/token` request with `grant_type=client_credentials` is not in
    the per-IP rule, so confidential clients keep their limits of today.
*   A limited request gets HTTP `429` from Rack::Attack, not a tool error.

### Logging, audit and feedback

*   `McpController` includes a new `ApiRequestLogging` concern, moved out of
    `Api::V1::BaseController`, with its `loggable_authenticatable` method. Each
    `/mcp` request with a known user writes one `ApiRequest` row. A request
    refused before the user is known (no token, a bad token) writes no row. The
    row holds:
    the user, the OAuth application as `authenticatable`, the redacted body, and
    two new columns: `mcp_tool` (`params.name` for `tools/call`, else the
    JSON-RPC `method`) and `mcp_intent` (`params.arguments.intent`, cut at 500
    characters).
*   The admin API request pages show "OAuth application" for the new
    `authenticatable` type, and can filter on it.
*   PaperTrail `whodunnit` is the person's `pd_id`, the same value that web
    changes record.
*   `pd_feedback` stores a row in `mcp_feedbacks`:

    | Column | Type | Notes |
    | --- | --- | --- |
    | `user_id` | uuid | the reporter |
    | `oauth_application_id` | uuid | the client |
    | `category` | string | `wrong_result`, `missing_field`, `confusing_description`, `error`, `missing_tool`, `other` |
    | `tool` | string, null | a tool name, or null for the whole server |
    | `summary` | string | cut at 120 characters |
    | `details` | text, null | cut at 2,000 characters |
    | `blocked` | boolean | the agent could not finish |
    | `intent` | text, null | cut at 500 characters |
    | `fingerprint` | string(8) | first 8 hex characters of SHA-256 over `category|tool|summary`, with the summary in lowercase and only letters, digits and single spaces |
    | `resolved_at`, `resolved_by_id` | datetime, uuid | set on the admin page |

*   `/admin/mcp_feedbacks` lists open reports grouped by fingerprint, with a
    count and the newest date. An admin can filter by tool and category, read
    one report, and mark a group resolved. A new report with the fingerprint of
    a resolved group opens the group again.
*   The page shows agent text as plain text. It never renders it as Markdown or
    HTML. A person can send at most 50 reports a day; more get a tool error.
*   The server instructions say what the server records and where.

### Agent guidance

*   **Server instructions**, 2,048 characters or fewer. They start with when to
    use the server ("is this link safe", "is this a scam", a suspicious email,
    text message, phone number or domain). Then they give the rules: kinds and
    detection, `retry_after_seconds`, untrusted content, ask before a change,
    stop and tell the person when a scope is missing, and what is logged.
*   **One source for each task.** Each task has one `SKILL.md` in
    `app/mcp_skills/<task>/`. The server serves it through the Skills extension,
    and builds an MCP prompt with the same steps from the same file, for clients
    without skills. A `min_level` key in the front matter sets who sees it.
*   Phase 1 task: `check-suspicious-message` (find every link, address and
    number in a message, call `pd_check_values`, then `pd_get_verdict` for each
    threat). Phase 2 tasks: `process-review-queue` (it tells the agent not to
    look up the item with `pd_check_value` first), `triage-report-cases`,
    `manage-protections` and `tune-iok-indicators`. Every tool except
    `pd_feedback` is a step of at least one task.
*   **Tool descriptions** start with what the tool does and when to use it,
    name the sibling tool for the nearby case, and state their limits.

### Rollout

*   Flipper flag `mcp_server` gates `/mcp`. When it is off for the person,
    `/mcp` answers `403`. The discovery documents and the OAuth pages work
    without it.
*   Flipper flag `mcp_staff_tools` gates phase 2: the staff tools, their scopes
    on the consent page and their skills.
*   Launch: the migration `db/migrate/20261219230000_enable_mcp_features.rb`
    turns both flags on for everyone (`Flipper.enable`). It is safe on a
    database without the flags and on one that has them already. A database
    made from `db/schema.rb` (development setup, test, CI) does not run it,
    so the flags stay off there, and tests turn them on where they need them.
*   The flags stay in `/admin/flipper` as kill switches. They do not decide who
    sees a tool: the account level and the token's scopes do (user 5 tools,
    trusted 9, admin 19).
*   Rollback: turn a flag off in `/admin/flipper`. Tokens stay valid but cannot
    call the gated tools. The migration's `down` turns both flags off for
    everyone. Turning a flag on for everyone removes the gates of single
    accounts, so after a rollback the owner turns the flag on again for the
    accounts that need it.
    A revert removes the code. The new tables and columns hold no data that
    other features read.

## Risks and Mitigations

| Risk | Impact | Mitigation | Left over |
| --- | --- | --- | --- |
| A stolen MCP token | Phase 1: checks and feedback as that person. Phase 2: staff reads, and writes only after confirmation in the thief's client. | Tokens last 2 hours; refresh rotates; **Connected apps** revokes; bearer header only on `/mcp`. | Doorkeeper stores tokens in plaintext for every client. Hashing them (`hash_token_secrets`) changes the existing clients, so it is a separate change. |
| Prompt injection from outside text | An agent follows instructions in WHOIS data or a case email. | `untrusted_content` fields; phase 2 writes need confirmation and refuse clients without it. | The agent can still be misled in what it tells the person. |
| Immature protocol parts | The `mcp` gem, SEP-2322 confirmation, SEP-2549 hints and the Skills extension are new or draft. | Pin the gem; phase 1 needs none of SEP-2322; phase 2 refuses writes when confirmation is missing. | A protocol change can need a gem update. |
| Migration of `oauth_applications.secret` to nullable | Could affect the existing confidential applications. | The migration only drops the constraint; tests for the existing OAuth flows and `/oauth/userinfo` must pass. | None known. |
| Cost of Doorkeeper changes | Registration, metadata documents and PKCE rules are custom code on top of Doorkeeper. | Ported code with tests from WIT Calendar; one `Oauth::` namespace. | A Doorkeeper upgrade needs a check of these parts. |
| `api_requests` growth | One row per `/mcp` request, including `tools/list`. | `ApiRequestPruneJob` already deletes old rows. | None known. |

## Alternatives Considered

### Alternative A: A separate TypeScript server that calls the JSON API

*   **Pros**: The TypeScript MCP SDK is the reference SDK. The server can deploy
    apart from the Rails app.
*   **Cons**: The staff actions have no JSON API, so new endpoints come first. A
    server that holds one service key loses the per-person author. It adds a
    process to deploy on arthur.
*   **Reason for Rejection**: Two layers for one job, and the per-person audit
    trail is only in the Rails process.

### Alternative B: An Executor app

*   **Pros**: No OAuth server and no migration are needed.
*   **Cons**: Only accounts in the author's Executor workspace can use it.
*   **Reason for Rejection**: The server must serve every phish.directory
    account.

### Alternative C: Every tool listed to every token

*   **Pros**: One `tools/list` for all, with `public` cache hints.
*   **Cons**: A `user`'s agent carries 14 staff tools that it can never call, on
    every turn. Every account sees the admin tools.
*   **Reason for Rejection**: The context cost and the exposure of the admin
    tools are larger than the cache gain.

### Alternative D: Tools listed by account level and token scope

*   **Pros**: The smallest list.
*   **Cons**: When a scope is missing, the agent cannot know that the tool
    exists, so it cannot tell the person to add the scope.
*   **Reason for Rejection**: The person loses the path to the missing scope.

### Alternative E: Reuse the scopes `read`, `write` and `admin`

*   **Pros**: No new scopes.
*   **Cons**: One `admin` checkbox gives cases, protections and IOK together.
    Tokens of the existing clients could call `/mcp`.
*   **Reason for Rejection**: Too coarse, and it opens `/mcp` to tokens made
    for other clients.

### Alternative F: One `mcp` scope

*   **Pros**: The simplest consent page.
*   **Cons**: An admin cannot connect an agent that can only check values.
*   **Reason for Rejection**: Every admin connection would hold every staff
    write.

### Alternative G: All tools in one release

*   **Pros**: Staff get their tools at the same time as everyone else.
*   **Cons**: The first release then needs confirmation, the staff refactor,
    PaperTrail changes and the injection risk of staff writes.
*   **Reason for Rejection**: Phase 1 can reach every account sooner and with
    no staff write risk.

### Alternative H: Feedback as GitHub issues

*   **Pros**: Reports sit next to the code.
*   **Cons**: The repo is public, so it needs a second private repo and a
    token. WIT Calendar's version is not merged, so there is no code to reuse.
*   **Reason for Rejection**: An admin page in the app works now and needs no
    outside account.

### Alternative I: `pd_check_value` waits for the first verdict

*   **Pros**: The agent gets a verdict other than `unknown` in one call more
    often.
*   **Cons**: A wait holds a Puma thread, a Radar scan takes minutes, and a
    bulk call cannot wait for 100 values.
*   **Reason for Rejection**: Thread cost with a small gain.

### Alternative J: Make the change when the client cannot confirm

*   **Pros**: Staff writes work in every client.
*   **Cons**: Injected text could make an agent protect a phishing domain with
    no person in the loop.
*   **Reason for Rejection**: A protection turns off detection for every user.

## Non-Functional Requirements

*   **Security**: see Risks and Mitigations. Brakeman must stay clean.
*   **Performance**: no tool waits for vendors. `pd_check_values` does the same
    queries as the bulk API. Each list tool pages, with a default of 20 and a
    maximum of 50.
*   **Rollout and rollback**: see Rollout.

## Future Improvements

*   **MCP Apps**: a verdict card in the client.
*   **MCP Registry and Server Card**: list the server after phase 1 is stable.
*   **Step-up authorization**: answer `403 insufficient_scope` with a scope
    challenge to clients that can ask the person for one more scope, when a test
    shows that a client does it. Today a missing scope means: revoke and connect
    again.
*   **Hash all Doorkeeper tokens** (`hash_token_secrets`), with a plan for the
    existing clients.
*   **OpenAI address ranges** for ChatGPT, as WIT Calendar's `McpPlatforms`
    does.
*   **Report a phish**: a tool for any user to report a value, after the
    product decides how a user report counts in scoring.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

The work is a stack of PRs made with `gh stack`, in this order. Each PR passes
`bin/ci` alone. Phase 1 is PRs 1 to 3. Phase 2 is PRs 4 to 6.

| PR | Content | `tools/list` names (user / trusted / admin) |
| --- | --- | --- |
| 1 | OAuth for MCP clients | no endpoint yet |
| 2 | Endpoint, base classes, the four check tools | 4 / 4 / 4 |
| 3 | Feedback, skills, docs | 5 / 5 / 5 |
| 4 | Staff model methods and PaperTrail | 5 / 5 / 5 |
| 5 | Confirmation and review tools (flag on) | 5 / 9 / 9 |
| 6 | Case, protection and IOK tools (flag on) | 5 / 9 / 19 |

With `mcp_staff_tools` off, every level sees 5 names after PR 3.

A "port" item copies the named WIT Calendar file
(`github.com/WITCodingClub/calendar-backend`) and keeps the behaviour that
the item states. It drops WIT-only parts: Yabeda metrics, `VersionService`,
Pundit `authorize`, `PageLinks`, `Catalog::*`, `FeatureFlags`, MCP Apps,
`Completions` and the `academic_planning` advisory.

### PR 1: OAuth for MCP clients

#### 1. `db/migrate/<ts>_prepare_oauth_for_mcp_clients.rb` (Create)

*   **Type / Scope**: Migration.
*   **Proposed Changes**:
    *   `oauth_applications.secret`: allow null.
    *   Add `oauth_applications.dynamic` (boolean, default false, not null).
    *   Add `oauth_access_grants.code_challenge` and `code_challenge_method`
        (string, null).
    *   The `down` step refuses to run when a row has a null secret.

#### 2. `config/initializers/doorkeeper.rb` (Modify)

*   **Type / Scope**: Configuration.
*   **Proposed Changes**:
    *   `optional_scopes :write, :admin, :check, :review, :cases, :protections,
        :iok`. The names are literals, because an initializer cannot load
        `McpTools::Scopes`. A test checks that the two lists match.
    *   `pkce_code_challenge_methods %w[S256]` and `force_pkce` for public
        applications.
    *   `force_ssl_in_redirect_uri { |uri| !Oauth::RedirectUris.loopback?(uri) }`.
    *   Keep `default_scopes :read`, `access_token_methods`, the token lifetime
        and `grant_flows` as they are.
    *   Use the custom authorizations controller (item 4).
    *   `base_controller "ApplicationController"` and the
        `store_location_for_redirect` call land first, in the separate fix
        `fix/oauth-authorize-current-user` (commit `1c0734c`). Without them
        `/oauth/authorize` raises `NameError` on `current_user` today. With this setting the `ApplicationController` before_actions
        (Ahoy, PaperTrail `user_for_paper_trail`) also run on the OAuth pages.
        That is wanted: those pages are web pages.
    *   In a `to_prepare` block, set
        `Doorkeeper::AuthorizedApplicationsController.layout "dashboard"`.

#### 3. `config/routes.rb` (Modify)

*   **Type / Scope**: Routes.
*   **Proposed Changes**:
    *   `use_doorkeeper`: `controllers authorizations: "oauth/authorizations"`;
        change `skip_controllers` to `:applications, :token_info`, so
        `authorized_applications` is on.
    *   `post "/oauth/register"`.
    *   `get "/.well-known/oauth-authorization-server"` and
        `get "/.well-known/oauth-protected-resource(/*resource_path)"`.
    *   Keep `/oauth/userinfo`.

#### 4. `app/controllers/oauth/authorizations_controller.rb`, `metadata_controller.rb`, `registrations_controller.rb` (Create, port)

*   **Type / Scope**: Controllers.
*   **Proposed Changes**:
    *   Port. Keep: PKCE checks, the `resource` check, registration validation,
        the `unavailable` page for a client whose metadata fails.
    *   The before_actions of `Oauth::AuthorizationsController`, in order:
        1.  `load_client_metadata_document`: a `client_id` that is an HTTPS URL
            loads or refreshes its `dynamic` application.
        2.  `check_resource`: a `resource` other than the `/mcp` URL is refused.
        3.  `normalize_scope`: for a `dynamic` application with a blank
            `scope`, set `params[:scope]` to `McpTools::Scopes::NAMES.join(" ")`.
            This runs before Doorkeeper's pre-authorization reads the scope.
        4.  `drop_unapproved_scopes`: for a `dynamic` application, remove the
            scopes that the consent rules drop. For any other application,
            remove MCP scope names.
        WIT's `sync_client_scopes` is not ported: an application's scopes are
        set once, at registration.
    *   For a `dynamic` application, the consent page follows the five rules in
        "Scopes and account levels", through
        `Oauth::ConsentScopes.new(user:, application:, requested:)`. Any other
        application gets Doorkeeper's normal page and its normal scopes.
    *   Layout: `application`, the layout of `/auth/login`.

#### 5. `app/services/oauth/{metadata,client_registration,client_metadata_document,metadata_document_client,redirect_uris,consent_scopes,invalid_client_metadata_error}.rb` (Create, port)

*   **Type / Scope**: Services.
*   **Proposed Changes**:
    *   Port. `Oauth::Metadata` lists only the five MCP scopes and the `/mcp`
        resource.
    *   `Oauth::MetadataDocumentClient` keeps `Net::HTTP`. This is an exception
        to the project's Faraday rule: the client pins the connection to the
        checked address (`ipaddr`) and stops reading at 10 KB while the body
        streams, and Faraday has no direct way to do both. A comment states
        the reason.
    *   `Oauth::ConsentScopes` takes the user and applies the level and phase
        rules. It drops WIT's `group`, `default` and `narrow_request?`.
    *   `Oauth::ClientRegistration` sets `dynamic: true`, no secret, and the
        five MCP scopes as the application's scopes.

#### 6. `app/services/mcp_tools/scopes.rb` (Create)

*   **Type / Scope**: Module.
*   **Proposed Changes**: `Scope = Data.define(:name, :label, :description,
    :min_level, :phase)`, with the five scopes; `NAMES`; `expand(string)`
    returns only MCP scope names; `consentable_for(user)`; `label(name)`.

#### 7. `app/views/oauth/authorizations/{new,error,unavailable}.html.erb`, `_scope.html.erb` (Create)

*   **Type / Scope**: Views (Seamrail, the project's design in `DESIGN.md`).
*   **Proposed Changes**: The consent page shows the client name, the redirect
    host, one `field` checkbox for each scope with its description, **Allow**
    (`btn btn-solid`) and **Deny** (`btn btn-outline`). Read `DESIGN.md` first
    and use only its tokens and the existing component classes.

#### 8. `app/views/doorkeeper/authorized_applications/index.html.erb` (Create)

*   **Type / Scope**: View override.
*   **Proposed Changes**: The Connected apps page in the `dashboard` layout:
    each application with its scope labels and the date of the first grant, and
    a **Revoke** button (Doorkeeper revokes every token of the application for
    the person).

#### 9. `app/helpers/navigation_helper.rb` (Modify)

*   **Proposed Changes**: Add `nav_item("Connected apps", ...)` to the
    "Developer" section, after "API keys". Reason: a person finds it next to
    the other access credentials. (`navigation_coverage_test.rb` checks only the
    admin and dashboard controllers, so it does not require this item.)

#### 10. `app/jobs/oauth_unused_clients_cleanup_job.rb` and `config/recurring.yml` (Create, Modify)

*   **Type / Scope**: Job (`OauthUnusedClientsCleanupJob`, `maintenance` queue).
*   **Proposed Changes**: A port of WIT's `Cleanup::UnusedOauthClientsJob`.
    It calls `destroy_all` on the `dynamic` applications that were created more
    than one day ago and have no unrevoked access token. Runs daily at 04:30.

#### 11. `config/initializers/cors.rb` (Modify)

*   **Proposed Changes**: A new `allow` block for any origin, with
    `credentials: false`, for `/mcp`, `/.well-known/*`, `/oauth/token`,
    `/oauth/register` and `/oauth/revoke`. It exposes `WWW-Authenticate` and
    `Mcp-Protocol-Version`.

#### 12. `config/initializers/rack_attack.rb` (Modify)

*   **Proposed Changes**:
    *   `MCP_OAUTH_PATHS`: `/oauth/register`, `/oauth/authorize`,
        `/oauth/token`, `/oauth/revoke`, and any path under `/.well-known/`.
    *   `mcp_unauthenticated?(req)`: the path is in `MCP_OAUTH_PATHS`, or it is
        `/mcp` and the request has no `Authorization` header. A
        `POST /oauth/token` with `grant_type=client_credentials` is not
        included, so confidential clients are not limited to 30 per minute.
    *   `mcp_platform?(req)`: the request comes from `160.79.104.0/21`.
    *   `req/ip` skips a request when `mcp_platform?` and
        `mcp_unauthenticated?` are both true.
    *   `mcp/platform`: 3,000 requests per minute for the platform range on
        `mcp_unauthenticated?` requests.
    *   `mcp/unauthenticated/ip`: 30 requests per minute per IP on
        `mcp_unauthenticated?` requests, except the platform range.
    *   `oauth_register/ip`: 10 requests per minute per IP on
        `POST /oauth/register`, except the platform range.
    *   `THROTTLED_POST_PATHS` does not change.

#### 13. `app/views/docs/oauth.html.erb` (Modify)

*   **Proposed Changes**: Lines 68-90 say that other scopes are refused.
    Add the five MCP scopes and a link to the MCP docs page.

#### 14. Tests for PR 1 (Create, Modify)

*   `test/integration/oauth_mcp_flow_test.rb` (Create):
    *   discovery documents;
    *   dynamic registration;
    *   a metadata document client, with a stubbed fetch;
    *   PKCE required for a public application;
    *   a wrong `resource` refused;
    *   a loopback redirect allowed in the test environment;
    *   for a `dynamic` application, a request with no `scope` treated as all
        five scopes;
    *   for an existing confidential application, a request with no `scope`
        and a request with `scope=read` each give a token with exactly `read`
        (regression test);
    *   for an existing confidential application, a request for `check` does
        not give `check`;
    *   the checkboxes for a `user`, a `trusted` and an `admin` account, with the
        phase 2 flag on and off;
    *   the return to the consent page after login;
    *   the token holds `check` plus the checked scopes;
    *   a refresh rotates the refresh token.
*   `test/services/oauth/metadata_document_client_test.rb` (Create): each guard.
*   `test/integration/oauth_scopes_config_test.rb` (Create): the Doorkeeper
    list matches `McpTools::Scopes::NAMES`.
*   `test/integration/connected_apps_test.rb` (Create): list and revoke.
*   `test/integration/rate_limiting_test.rb` (Modify): the platform rules, the
    register limit, and a `client_credentials` token request that the per-IP
    rule does not count.
*   `test/jobs/oauth_unused_clients_cleanup_job_test.rb` (Create).
*   These must pass with no edits: the `/oauth/userinfo` tests in
    `api_authentication_test.rb` and `user_json_contract_test.rb`,
    `identity_api_test.rb`, `saml_idp_test.rb`.

### PR 2: Endpoint, base classes and the check tools

#### 15. `Gemfile`, `Gemfile.lock` (Modify)

*   **Proposed Changes**: `gem "mcp", "~> 1.11"`. Read the gem's docs with
    Context7 before the server code.

#### 16. `db/migrate/<ts>_add_mcp_columns_to_api_requests.rb` (Create)

*   **Proposed Changes**: Add `api_requests.mcp_tool` (string, null) and
    `api_requests.mcp_intent` (text, null).

#### 17. `app/controllers/concerns/api_request_logging.rb` (Create) and `app/controllers/api/v1/base_controller.rb` (Modify)

*   **Proposed Changes**:
    *   Move `log_api_request`, `write_api_request_log`, their helpers and the
        existing private `loggable_authenticatable` (today at
        `base_controller.rb:166-168`) into the concern. The API controller
        keeps its current definition.
    *   Add a hook `api_request_extra_attributes` that returns `{}` in the
        concern. `write_api_request_log` merges it into the row.
    *   `McpController` overrides `loggable_authenticatable` to return the
        token's `Doorkeeper::Application`, and sets `@current_user` so the row
        gets the user.
    *   `McpController#api_request_extra_attributes` parses the JSON-RPC body:
        `mcp_tool` is `params.name` when `method` is `tools/call`, else
        `method`; `mcp_intent` is `params.arguments.intent`, cut at 500
        characters. A body that does not parse gives `nil` for both.
    *   A request refused before the user is known writes no row, because
        `loggable_authenticatable` is `nil`.
    *   `api_request_logging_test.rb` must pass with no edits.

#### 18. `app/models/api_request.rb` and the admin API request views (Modify)

*   **Files**: `app/models/api_request.rb`,
    `app/controllers/admin/api_requests_controller.rb`, the views in
    `app/views/admin/api_requests/`.
*   **Proposed Changes**:
    *   `ApiRequest`: add `oauth_application?` and the scope
        `for_oauth_applications` (`authenticatable_type: "Doorkeeper::Application"`).
    *   `Admin::ApiRequestsController::SCOPE_FILTERS[:auth_type]` gets
        `"oauth" => :for_oauth_applications`.
    *   The list and the detail page show "OAuth application" and the MCP tool
        for these rows.

#### 19. `app/controllers/mcp_controller.rb` (Create, port of `Api::McpController`)

*   **Type / Scope**: Controller, `ActionController::API`.
*   **Proposed Changes**:
    *   Read the token with
        `Doorkeeper::OAuth::Token.authenticate(request, :from_bearer_authorization)`.
    *   No token: `401` with `WWW-Authenticate` (`resource_metadata`, and
        `scope` with the five MCP scopes).
    *   Invalid or expired token: `401` with `error="invalid_token"`.
    *   No resource owner: `401`.
    *   `McpTools::Scopes.expand` is empty: `403 insufficient_scope`.
    *   `!user.can_authenticate?`: `403`.
    *   `Flipper.enabled?(:mcp_server, user)` is false: `403`.
    *   A `before_action` sets `PaperTrail.request.whodunnit = user.pd_id`.
    *   Then build `McpTools::Server` and run the stateless transport.
    *   `method_not_allowed` answers `405`.
    *   No step-up 403 and no metrics in this version.

#### 20. `config/routes.rb` (Modify)

*   **Proposed Changes**: `post "/mcp", to: "mcp#create"`;
    `match "/mcp", to: "mcp#method_not_allowed", via: [:get, :delete]`.

#### 21. `app/services/mcp_tools.rb` (Create)

*   **Proposed Changes**: `McpTools.all` (every tool class);
    `McpTools.for(user)` (classes whose minimum level the person meets and whose
    phase flag is on for the person); `McpTools.find(name)`.

#### 22. `app/services/mcp_tools/server.rb` (Create, port)

*   **Proposed Changes**:
    *   `NAME = "phish-directory"`, `title`, `DESCRIPTION`, `INSTRUCTIONS` (see
        Agent guidance), `MAX_INSTRUCTIONS_LENGTH = 2_048`.
    *   Icon: `public/apple-touch-icon-180x180.png`.
    *   `tools: McpTools.for(user)`; prompts and skills from PR 3 when present.
    *   `cache_scope: "private"`, `ttl_ms: 300_000`.
    *   Request state sealing with a key from `secret_key_base` and the salt
        `REQUEST_STATE_SALT`, 10 minutes (used from PR 5).
    *   `SdkServer`, the subclass of the gem's server, stays nested in
        `server.rb`, as in WIT. There is no `sdk_server.rb`.
    *   `input_required_legacy_shim: false`: a client on an older protocol gets
        the refusal of "Confirmation", not a shim.

#### 23. `app/services/mcp_tools/base_tool.rb`, `tool_error.rb`, `schemas.rb` (Create, port)

*   **Proposed Changes** for `BaseTool`:
    *   `requires_scope` and `min_level`, set after `description`.
        `requires_scope` adds the fixed sentence "Needs the <label> scope." for
        scopes other than `check`.
    *   Adds the optional `intent` property to every input schema, and removes
        `intent` from the arguments before `perform` runs.
    *   An argument that is not in the schema gives a tool error.
    *   A missing scope gives a tool error with the label and the fix.
    *   `ToolError`, `ActiveRecord::RecordNotFound` and
        `ActiveRecord::RecordInvalid` become `isError` results with text only. Other exceptions go to the error reporter
        (`Rails.error.report`, as in WIT) and give "Internal error. Try again
        later."
    *   Each tool returns `structuredContent` that matches its `output_schema`,
        and a short text form.
*   `Schemas`: the verdict, the source entry and the IOK match.

#### 24. `app/services/phish/bulk_observe.rb` (Create) and `app/controllers/api/v1/observable_checks.rb` (Modify)

*   **Proposed Changes**: `validate` and `observe`, as in "Checks". The concern
    calls them. The API's responses do not change.

#### 25. `app/services/phish/scoring.rb` (Modify)

*   **Proposed Changes**: In `summary`, keep `details[:matched_indicators]` as
    `matched_indicators` for the `iok` service, when it is not empty. Nothing
    else changes.

#### 26. `app/services/mcp_tools/{check,check_bulk,get_verdict,whois}.rb` (Create)

*   **Proposed Changes**: The four tools in the phase 1 table, with the kind
    detection and `check_status` rules in "Checks". `pd_get_verdict` follows
    "Verdict reasons". `pd_get_whois` wraps WHOIS text fields as
    `untrusted_content` and maps the service errors as "Errors" says.
*   A constant `McpTools::KIND_MODELS` maps each kind name to its model through
    `Phish::Observable.kinds`, and to the `Phish::Protection` type for
    `domain` and `url`.

#### 27. `config/initializers/rack_attack.rb` (Modify)

*   **Proposed Changes**: `mcp_token_bucket(req)` and the `mcp/burst`,
    `mcp/minute` and `mcp/hour` throttles in "Rate limits".

#### 28. Tests for PR 2 (Create, Modify)

*   `test/integration/mcp_endpoint_test.rb` (Create):
    *   `401` without a token, with the scope list;
    *   `401` for a token in the query string;
    *   `401` for a `client_credentials` token;
    *   `403` for a token with only `read`;
    *   `403` for a token whose application is not `dynamic`, even with an MCP
        scope;
    *   `403` for a locked user;
    *   `403` with the flag off;
    *   `405` on `GET`;
    *   `tools/list` gives 4 names for a `user`, a `trusted` and an `admin`
        account;
    *   one `ApiRequest` row per call, with `mcp_tool` and `mcp_intent`;
    *   no `ApiRequest` row for a request without a token;
    *   `intent` does not reach `perform`.
*   `test/services/mcp_tools/{check,check_bulk,get_verdict,whois}_test.rb`
    (Create): each kind, kind detection, invalid values, the 100 limit,
    `check_status`, IOK matches present and absent, untrusted wrapping, and
    for `pd_get_whois` each of `DomainNotFoundError`, `UnavailableError` and
    `RateLimitError`.
*   `test/services/phish/bulk_observe_test.rb` (Create).
*   `test/services/phish/scoring_test.rb` (Modify): the IOK summary keeps the
    matches.
*   `test/services/mcp_tools/output_schemas_test.rb` (Create, port): each
    tool's result matches its schema, with full and sparse data.
*   `test/services/mcp_tools/server_test.rb` (Create): instructions length,
    annotations, cache hints.
*   `test/integration/rate_limiting_test.rb` (Modify): the per-token throttles.
*   These must pass with no edits: `domain_check_test.rb`,
    `email_check_test.rb`, `phone_number_check_test.rb`,
    `api_request_logging_test.rb`.

### PR 3: Feedback, skills and docs

#### 29. `db/migrate/<ts>_create_mcp_feedbacks.rb` and `app/models/mcp_feedback.rb` (Create)

*   **Proposed Changes**: The table in "Logging, audit and feedback", with UUID
    keys, an index on `(fingerprint, resolved_at)` and on `created_at`. The model
    cuts the text fields, computes the fingerprint and limits a person to 50
    reports a day. `app/models/user.rb` gets `has_many :mcp_feedbacks`.

#### 30. `app/services/mcp_tools/feedback.rb` (Create)

*   **Proposed Changes**: `pd_feedback`. The description starts: "Report a
    problem with these tools, or ask for a tool that does not exist." It returns
    "Recorded. Continue with the tools you have." `tool` is a free string in
    the schema, so the list stays the same for every person. `perform` checks it
    against `McpTools.for(user)` and returns a tool error that lists the valid
    names when it is not one of them.

#### 31. `app/controllers/admin/mcp_feedbacks_controller.rb` and `app/views/admin/mcp_feedbacks/{index,show}.html.erb` (Create)

*   **Proposed Changes**: The grouped list with filters, one report, and
    **Mark resolved** for a group: `post :resolve, on: :collection` with the
    `fingerprint` parameter. The counts cover open reports only. Agent text is
    shown as plain text.
    `app/helpers/navigation_helper.rb` gets an "MCP feedback" item in the admin
    section. Add the routes in the `admin` namespace.

#### 32. `app/mcp_skills/check-suspicious-message/SKILL.md`, `app/services/mcp_tools/skills.rb`, `app/services/mcp_tools/prompts.rb`, `config/initializers/mcp_skills.rb` (Create)

*   **Proposed Changes**:
    *   The skill for phase 1, with `min_level: user` in its front matter.
        Every tool name is in a code span.
    *   `Skills` loads `app/mcp_skills/*` at boot (the initializer) and filters
        by `min_level` and the phase flag.
    *   `Prompts` builds one prompt per skill from the same `SKILL.md` body.

#### 33. `app/views/docs/mcp.html.erb` and `app/views/layouts/docs.html.erb` (Create, Modify)

*   **Proposed Changes**: The public docs page: connect Claude and Claude Code,
    the tools, the scopes, what is logged, how to revoke. Add it to the docs
    sidebar in `layouts/docs.html.erb`.

#### 34. `CLAUDE.md` (Modify)

*   **Proposed Changes**: An "MCP Server" section: the endpoint, the
    `McpTools::` layout, the scope table, the two flags, and the steps to add a
    tool.

#### 35. Tests for PR 3 (Create)

*   `test/services/mcp_tools/feedback_test.rb`: stores, cuts, fingerprints, the
    daily limit, a `tool` name that the person cannot see.
*   `test/integration/admin_mcp_feedbacks_test.rb`: grouping, filters, resolve,
    a resolved group opened again, plain-text rendering.
*   `test/services/mcp_tools/skills_test.rb`: every code span is a tool name;
    filtering by level.
*   `test/services/mcp_tools/prompts_test.rb`.
*   `test/integration/mcp_endpoint_test.rb` (Modify): `tools/list` gives 5
    names.

### PR 4: Staff model methods and PaperTrail

#### 36. `app/models/concerns/classifiable.rb` (Modify)

*   **Proposed Changes**:
    *   `classification_refusal_for(user)` returns one of three reasons, or
        nil: already classified by this person, not classifiable (not phishing
        or suspicious), or marked clean.
    *   `mark_clean_refusal` returns the reason an item cannot be marked clean
        (not suspicious, already marked), or nil.
    *   `Dashboard::ClassificationsController` checks only for nil. It keeps its
        own flash text, so its messages do not change.

#### 37. `app/services/review/queue.rb` (Create) and `app/controllers/dashboard/classifications_controller.rb` (Modify)

*   **Proposed Changes**: `Review::Queue.new(user)` with `next_item`,
    `items(limit:)` and `stats`, moved from the controller with
    `CLASSIFIABLE_KINDS = %w[domain url]`. `Review::Queue.find_item(public_id)`
    maps `dom_` and `url_` to the model and raises `RecordNotFound` for others.

#### 38. `app/models/report/case.rb` (Modify) and `app/controllers/admin/report/cases_controller.rb` (Modify)

*   **Proposed Changes**:
    *   `escalate_by!(user)`: guard `may_escalate?`, `escalate!`, and the
        `TeamNotificationMailer` with the reason text the controller sends today.
    *   `retry_submission_by!(submission_public_id)`: find the submission of
        this case, guard `may_retry_submission?`, `retry_submission!`, and
        `Report::SubmitReportJob.perform_later`. It takes no user: PaperTrail
        `whodunnit` records the author.
    *   The controller calls both. `resolve` stays `may_resolve?` then
        `resolve!`, and the tool calls the same two methods.

#### 39. `app/models/phish/protection.rb`, `app/models/iok/indicator.rb` (Modify)

*   **Proposed Changes**:
    *   `Phish::Protection`: `has_paper_trail`.
    *   `Iok::Indicator`: `has_paper_trail only: %i[enabled severity_override],
        on: %i[update]`. The daily sync rewrites the other columns and creates
        rows, so only admin changes make versions.
    *   `Iok::Indicator.search(query)`: the `title ILIKE OR slug ILIKE` query,
        moved from `Admin::IokIndicatorsController#search`, which then calls
        it.
    *   `Iok::Indicator.with_effective_severity(severity)`:
        `where("COALESCE(severity_override, severity) = ?", severity)`.
    *   `Phish::Protection.search(query)`: `protectable_value ILIKE`.
    The review actions keep their existing author columns
    (`Scam::Classification#user`, `marked_clean_by_id`), with no PaperTrail.

#### 40. Tests for PR 4

*   `test/models/concerns/classifiable_test.rb` (Create): the three reasons
    and the clean-mark reasons.
*   `test/services/review/queue_test.rb` (Create).
*   `test/models/report/case_test.rb` (Modify): each guard and side effect of
    `escalate_by!` and `retry_submission_by!`.
*   `test/models/iok/indicator_test.rb` (Modify): a sync update makes no
    version; an admin change of `enabled` makes one; `search` and
    `with_effective_severity`.
*   These must pass with no edits: `dashboard_classifications_test.rb`,
    `admin_report_pages_test.rb`, `admin_iok_indicators_test.rb`.

### PR 5: Confirmation and the review tools

#### 41. `app/services/mcp_tools/base_write_tool.rb` and `confirmation.rb` (Create, port)

*   **Proposed Changes**:
    *   Port `write_hints(destructive:, open_world:)` and
        `with_confirmation(message, unchanged:, version:)`.
    *   Add the refusal: when the request does not declare form elicitation on
        the 2026-07-28 protocol, raise a `ToolError` with the page URL of the
        tool's area (see "Confirmation"). Each write tool defines
        `refusal_url(args)`.
    *   `version:` takes the values in "Confirmation". For example
        `pd_escalate_case` passes `version: kase.status`, and
        `pd_retry_submission` passes `version: submission.status`.
    *   `pd_skip_review` inherits `BaseTool`, not `BaseWriteTool`, so it has no
        confirmation.

#### 42. `app/services/mcp_tools/{get_next_review,classify,mark_clean,skip_review}.rb` (Create)

*   **Proposed Changes**: The review tools. They call `Review::Queue` and the
    PR 4 methods. `pd_get_next_review` returns the category and subcategory
    keys of `Scam.taxonomy_for_select`, and no other classifications.

#### 43. `app/mcp_skills/process-review-queue/SKILL.md` (Create)

*   **Proposed Changes**: The review task, with `min_level: trusted`.

#### 44. Tests for PR 5

*   `test/services/mcp_tools/confirmation_test.rb` (Create, port): accept,
    decline, cancel, refusal without elicitation, a changed or expired state, a
    state of another user, a changed version.
*   Test files: `test/services/mcp_tools/{get_next_review,classify,mark_clean,skip_review}_test.rb`.
    Each covers: scope missing, level too low, each
    guard, success with the author column.
*   `test/integration/mcp_endpoint_test.rb` (Modify): with the flag on,
    `tools/list` gives 5, 9 and 9 names.

### PR 6: Case, protection and IOK tools

#### 45. `app/services/mcp_tools/{search_cases,get_case,escalate_case,resolve_case,retry_submission}.rb` (Create)

*   **Proposed Changes**: The case tools. `pd_search_cases` uses
    `Report::Case.search` and a cursor: base64url JSON of
    `[created_at ISO 8601, id]`; a bad cursor gives a tool error.
    `McpTools::Cursor` holds the encode and decode steps, and the protection
    and IOK tools use it too.
    `pd_get_case` uses `find_by_public_id` or `find_by_flake_id`.

#### 46. `app/services/mcp_tools/{list_protections,add_protection,remove_protection}.rb` (Create)

*   **Proposed Changes**: The protection tools. `kind` maps to
    `Phish::Protection::PROTECTABLE_TYPES` (`domain` to `Phish::Domain`, `url`
    to `Phish::Url`, through `McpTools::KIND_MODELS`). An email or phone value
    gives a tool error. Removing a protection that is already removed gives
    "not found". `pd_search_protections` uses `Phish::Protection.search` and
    `McpTools::Cursor` on `[created_at, id]`.

#### 47. `app/services/mcp_tools/{search_iok_indicators,update_iok_indicator}.rb` (Create)

*   **Proposed Changes**: The IOK tools. A severity is checked with
    `Iok::Severity.valid?`. `pd_search_iok_indicators` uses
    `Iok::Indicator.search`, `with_effective_severity` and `McpTools::Cursor`
    on `[slug, id]`.

#### 48. `app/mcp_skills/triage-report-cases/SKILL.md` (Create)

*   **Proposed Changes**: The case task, with `min_level: admin`.

#### 49. Tests for PR 6

*   Test files: `test/services/mcp_tools/{search_cases,get_case,escalate_case,resolve_case,retry_submission,list_protections,add_protection,remove_protection,search_iok_indicators,update_iok_indicator}_test.rb`
    and `test/services/mcp_tools/cursor_test.rb`. They have the same cases as
    PR 5, plus: retry queues the job, a replayed confirmation of a retry after
    the retry ran queues no second job, escalate sends the mail, a resolved
    case cannot be escalated, each refusal names the right page URL, PaperTrail versions with the person's `pd_id` for protections and
    IOK indicators.
*   `test/integration/mcp_endpoint_test.rb` (Modify): with the flag on,
    `tools/list` gives 5, 9 and 19 names.

### Verification Plan

*   **Checks**: `bin/ci` on each PR (RuboCop, Brakeman, bundler-audit,
    `bin/rails test`).
*   **Tool list**: run
    `npx @modelcontextprotocol/inspector --cli http://localhost:3000/mcp --method tools/list`
    with a token for a `user`, a `trusted` and an `admin` account. Each token
    has every scope that the account's level allows.
*   **Sign-in**: connect Claude Code (`claude mcp add --transport http`) to a
    development server, and complete the consent page by hand.
*   **Evaluation**: write 10 read-only questions whose answers do not change
    during the test, for example the verdict of a protected domain or of a
    phishing domain from a closed case. Give them to a fresh agent that has only
    this server. Trace each wrong answer to a tool and its description, then fix
    it.
*   **Production, phase 1**: turn on `mcp_server` for the owner account only.
    Connect claude.ai and run CUJs 1 to 6.
*   **Phase 2**: check whether Claude Code and claude.ai declare form
    elicitation on the 2026-07-28 protocol. Turn on `mcp_staff_tools` for the
    owner, and run CUJs 7 to 11.

[mcp-auth]: https://modelcontextprotocol.io/specification/draft/basic/authorization
[rfc9728]: https://www.rfc-editor.org/rfc/rfc9728
[rfc8414]: https://www.rfc-editor.org/rfc/rfc8414
[rfc7591]: https://www.rfc-editor.org/rfc/rfc7591
[rfc8707]: https://www.rfc-editor.org/rfc/rfc8707

--------------------------------------------------------------------------------

*Drafted with EGM*
