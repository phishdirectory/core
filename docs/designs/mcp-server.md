# phish.directory MCP server

*   **Author:** Jasper Mayone
*   **Status:** Proposed
*   **Date:** 2026-12-19

--------------------------------------------------------------------------------

## Overview

phish.directory gets a Model Context Protocol (MCP) server inside the Rails
app. A person connects an AI client (Claude, Claude Code, ChatGPT or another
MCP client) to `https://phish.directory/mcp`, signs in with their
phish.directory account, and approves the permissions that the client asks for.
The client can then check domains, URLs, email addresses and phone numbers,
read why a verdict was given, and, for staff, work the review queue and the
report cases.

One server serves every audience. What a connection can do depends on two
things together: the OAuth scopes that the person approved, and the access level
of their account (`user`, `trusted`, `admin`, `superadmin`, `owner`). A scope
never gives more than the account has.

The design follows the MCP server of WIT Calendar
(`~/dev/school/witcc/calendar/backend`, `docs/mcp.md`): the `mcp` gem in the
Rails process, Doorkeeper as the OAuth 2.1 server, one Ruby class for each tool,
skills and prompts for the main jobs, and confirmation (MCP elicitation) before a
tool changes data.

## The Problem

Today an agent can use phish.directory only through the JSON API with a
`pdat_*` key. That has three problems:

1.  **The person must handle a key.** To connect Claude, a person makes an API
    key in the dashboard and pastes it into a config file. Claude.ai connectors
    cannot use a pasted key at all: they need OAuth.
2.  **The agent must know the API.** It must know the endpoint for each kind,
    the parameter names, the bulk limit, and what the fields of a verdict mean.
    Nothing tells it when to use phish.directory, so it does not call it for "is
    this link safe?" unless the person names the service.
3.  **Staff work has no API.** The review queue (classify, mark clean, skip),
    the report cases (escalate, resolve, retry a submission), the protections
    and the IOK indicators have only HTML pages. A trusted reviewer or an admin
    cannot hand any of that work to an agent.

The MCP server fixes all three: OAuth sign-in from the client, tools that
describe when to use them and what their results mean, and tools for the staff
jobs that call the same models and checks as the dashboard.

## Goals

*   A person connects Claude (claude.ai custom connector) or Claude Code
    (`claude mcp add --transport http`) with only the endpoint URL. Sign-in uses
    OAuth 2.1 with PKCE, and the person approves each permission on a consent
    page.
*   Any account holder's agent can check one value or up to 100 values of any
    kind, and get the verdict, the confidence, the scam category and the reason
    (vendor answers, IOK matches, protection, trusted source).
*   A `trusted` reviewer's agent can work the classification queue: get the next
    item with its evidence, then classify it, mark it clean or skip it.
*   An `admin`'s agent can triage report cases (find, read, escalate, resolve,
    retry a submission), manage protections, and change the severity of an IOK
    indicator.
*   Every tool that changes data asks the person to confirm in the client
    before it makes the change, when the client supports confirmation.
*   Every change made through MCP has the person as its Paper Trail author,
    and every tool call is logged as an API request, as for the JSON API.
*   A check through MCP gives the same answer as `/api/v1/<kind>/check`, because
    both call the same model code (`Model.observe`, `as_api_json`).
*   The server ships with its agent guidance: server instructions, tool
    descriptions that say when to use each tool, one skill and one prompt for
    each main job, and a `pd_feedback` tool that files feedback as a private
    GitHub issue.
*   A fresh agent with only this server answers 10 evaluation questions
    correctly (mcp-design Step 5).

## Non-Goals

*   **Account and key management.** No tools to create, suspend or change users,
    to impersonate a user, or to make, trust or revoke service keys. These stay
    in the admin pages, where a person does them by hand.
*   **Arbitrary data access.** No SQL tool and no Blazer, PgHero, Flipper or
    Mission Control access.
*   **Trusted-source ingestion.** The `/api/v1/source/*` endpoints stay for
    service keys. An agent does not push verdicts in as a trusted source.
*   **Webhook and SAML administration.** These stay in the admin pages.
*   **A separate MCP service.** No second process, no TypeScript server and no
    Executor app.
*   **Replacing the JSON API.** The `/api/v1` endpoints and `pdat_*` keys stay as
    they are.
*   **MCP Apps (UI in the client), the MCP Registry listing and the Server
    Card** in the first version. Future Improvements lists them.

## Open Questions

*   **Feedback repository**: this repo (`phishdirectory/core`) is public, so
    `pd_feedback` issues need a separate private repo, for example
    `phishdirectory/mcp-feedback`, and a fine-grained token for it. The repo
    and the token do not exist yet. Until they do, reports stay in the
    `mcp_feedbacks` table only.

Decided during drafting (kept here so a later session does not ask again):

*   **Tool visibility**: decided by the author: list by account level. See
    "Tool visibility" in the Technical Plan.
*   **Scope names**: decided by the author: MCP area scopes `check`, `review`,
    `cases`, `protections`, `iok`.
*   **Existing OAuth clients**: follows from the scopes. A token from an
    existing client holds only `read`, `write` or `admin`, which give no MCP
    tool, so it gets `403` on `/mcp`.
*   **Vendor cost of checks**: the drafter's call. See "Rate limits".
*   **Waiting for a fresh verdict**: the drafter's call: no wait. See
    "Checks".

## Critical User Journeys (CUJs)

### CUJ 1: Connect Claude

*   **Given**: a person has a phish.directory account and uses claude.ai.
*   **When**: they add a custom connector with `https://phish.directory/mcp`,
    sign in with a magic link, and select **Allow** on the consent page.
*   **Then**: the connector shows as connected. The token holds only the scopes
    that they checked. The dashboard lists the app under connected apps, with a
    **Disconnect** button that revokes the token.

### CUJ 2: Check a suspicious link

*   **Given**: a connected `user` account with the `check` permission.
*   **When**: the person pastes a link from an email and asks "is this safe?",
    without naming phish.directory.
*   **Then**: the agent calls `pd_check` with the URL. The result gives the
    verdict, the confidence, the scam category and the time of the last check.
    When the value is new, the result says that a check is running and when to
    ask again.

### CUJ 3: Ask why

*   **Given**: CUJ 2 gave the verdict `phishing`.
*   **When**: the person asks "why do you think so?"
*   **Then**: the agent calls `pd_get_verdict` with the `verdict_id` from CUJ 2.
    The result lists each source: the vendor answers, any IOK rule that matched
    with its severity, a protection, or the trusted source. Text that came from
    the checked page is marked as untrusted data.

### CUJ 4: Check many values

*   **Given**: a person has a list of 40 domains from a mail log.
*   **When**: they ask the agent to check them.
*   **Then**: the agent calls `pd_check_bulk` one time. Values that are not
    valid come back by name with the reason. A list of more than 100 gets a tool
    error that says to split it.

### CUJ 5: Work the review queue

*   **Given**: a `trusted` account that approved the `review` permission.
*   **When**: the reviewer asks the agent to "go through the review queue".
*   **Then**: the agent calls `pd_get_next_review`, reads the evidence, and
    proposes a classification. Before `pd_classify`, `pd_mark_clean` or
    `pd_skip_review` makes a change, the client asks the reviewer to confirm.
    The change has the reviewer as its author.

### CUJ 6: Triage report cases

*   **Given**: an `admin` account that approved the `cases` permission.
*   **When**: the admin asks "which cases need manual review?"
*   **Then**: the agent calls `pd_search_cases` with `needs_manual_review: true`,
    reads one with `pd_get_case`, and with confirmation calls
    `pd_escalate_case`, `pd_resolve_case` or `pd_retry_submission`. A case
    status change that the case's state machine does not allow gets a tool error
    with the current status.

### CUJ 7: Protect a domain

*   **Given**: an `admin` account that approved the `protections` permission.
*   **When**: the admin asks to protect `example.org` because a vendor flags it
    by mistake.
*   **Then**: the agent calls `pd_add_protection`, the admin confirms, and later
    checks of that domain give `protected`.

### CUJ 8: A call without the access

*   **Given**: a `user` account, or a token without the needed permission.
*   **When**: the agent calls a staff tool.
*   **Then**: nothing changes. The result is a tool error that says which
    permission or access level is missing and how to get it. The server never
    reveals data of a record that the account cannot see.

## Technical Plan (Architecture)

### Shape

The MCP server is part of the Rails app. It adds no process, no queue and
no database. It uses the models, jobs and mailers that the dashboard and the
JSON API use. The design copies WIT Calendar's MCP server where the problem is
the same, and differs where phish.directory differs: the account levels, the
staff tools and the vendor quotas.

```mermaid
flowchart LR
  accTitle: Parts of the MCP server
  accDescr: An MCP client posts to /mcp. McpController checks the Doorkeeper token and builds McpTools::Server for the user, the scopes and the account level. The server runs one tool class, which calls the same models and action objects that the dashboard and admin controllers call.
  C[MCP client] -->|POST /mcp, Bearer token| MC[McpController]
  MC -->|token check| DK[(Doorkeeper tokens)]
  MC --> S[McpTools::Server.build]
  S --> T[Tool class]
  T --> M[Models: Phish::*, Verdict, Report::Case, Phish::Protection, Iok::Indicator]
  T --> A[Action objects shared with the dashboard and admin controllers]
  T --> J[Jobs: PhishCheckJob, Report::SubmitReportJob]
  MC --> L[(ApiRequest log, mcp_tool_calls)]
```

### Transport and endpoint

*   `POST /mcp` on the main host (`https://phish.directory/mcp`). Streamable
    HTTP in stateless mode with JSON responses, as in WIT Calendar. `GET` and
    `DELETE /mcp` answer `405` with `Allow: POST`.
*   `McpController` builds a new `McpTools::Server` for each request, with the
    user, the expanded scopes, the OAuth application and the request. The server
    keeps nothing between requests, so either Puma worker can answer any call.
*   Protocol version: the newest that the `mcp` gem supports (WIT Calendar uses
    1.11 and the 2026-07-28 wire). Older clients work, but they get no
    confirmation step (see "Confirmation").

### Sign-in

The sign-in follows the MCP authorization spec, as WIT Calendar does. Doorkeeper
is already installed, with refresh tokens and authorization codes. PKCE is not
possible yet: `oauth_access_grants` has no `code_challenge` columns, and
`oauth_applications.secret` cannot be null, so a public client cannot exist.
A migration fixes both. The plan adds what an MCP client needs to find and use
Doorkeeper:

| Endpoint | Standard | State now |
| --- | --- | --- |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 | add |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 | add |
| `POST /oauth/register` | RFC 7591 dynamic client registration | add |
| `client_id` as an HTTPS URL | client ID metadata document | add |
| `GET /oauth/authorize` | consent page | exists; replace the page |
| `POST /oauth/token`, `POST /oauth/revoke` | code exchange, refresh, revoke | exists |

```mermaid
sequenceDiagram
  accTitle: How an MCP client signs in
  accDescr: The client posts to /mcp with no token and gets 401 with the resource metadata URL. It reads the metadata, registers or sends a client ID metadata URL, and opens /oauth/authorize. The person signs in with a magic link or password, checks the permissions and selects Allow. The client trades the code for tokens and calls /mcp.
  participant C as MCP client
  participant M as /mcp
  participant A as Doorkeeper (/oauth)
  participant U as Person (browser)
  C->>M: POST (no token)
  M-->>C: 401, WWW-Authenticate: resource_metadata, scope
  C->>A: GET /.well-known/oauth-protected-resource
  C->>A: GET /.well-known/oauth-authorization-server
  alt dynamic client registration
    C->>A: POST /oauth/register
    A-->>C: client_id
  else client ID metadata document
    Note over C,A: client_id is an HTTPS URL
  end
  C->>U: open /oauth/authorize (PKCE S256)
  U->>A: sign in (magic link or password), check boxes, Allow
  A-->>C: redirect with code
  C->>A: POST /oauth/token (code, code_verifier)
  A-->>C: access token, refresh token
  C->>M: POST with Bearer token
```

Rules:

*   A client that registers itself, or that uses a metadata document, is a
    public client: no secret, and PKCE with `S256` is required. The existing
    confidential clients keep working as they do now.
*   A redirect URI uses `https`. A local client (Claude Code) may use `http` on
    `localhost` or `127.0.0.1`.
*   When a client sends the `resource` parameter (RFC 8707), it must be the
    `/mcp` URL.
*   The metadata document fetch has the SSRF guards of WIT Calendar's
    `Oauth::MetadataDocumentClient`: HTTPS on port 443, public addresses only,
    no redirects, 5-second timeout, 10 KB limit.
*   A self-registered client that has held no token for one day is deleted by a
    cleanup job.
*   The sign-in page is the existing `/auth/login` (magic link or password).
    After sign-in, Doorkeeper returns the person to the consent page.
*   The dashboard gets a **Connected apps** page that lists each app with its
    permissions, and a **Disconnect** button that revokes its tokens.

### Scopes and account levels

A tool runs only when both checks pass: the token holds the tool's scope, and
the account's level is at least the tool's level.

| Scope | Consent page | Tools | Lowest account level |
| --- | --- | --- | --- |
| `check` | always given, no checkbox | `pd_check`, `pd_check_bulk`, `pd_get_verdict`, `pd_whois`, `pd_feedback` | `user` |
| `review` | checkbox, starts unchecked | `pd_get_next_review`, `pd_classify`, `pd_mark_clean`, `pd_skip_review` | `trusted` |
| `cases` | checkbox, starts unchecked | `pd_search_cases`, `pd_get_case`, `pd_escalate_case`, `pd_resolve_case`, `pd_retry_submission` | `admin` |
| `protections` | checkbox, starts unchecked | `pd_list_protections`, `pd_add_protection`, `pd_remove_protection` | `admin` |
| `iok` | checkbox, starts unchecked | `pd_search_iok_indicators`, `pd_update_iok_indicator` | `admin` |

*   The consent page shows a checkbox only for a scope that the account's level
    can use. A `user` sees no checkboxes. A `trusted` account sees `review`.
*   The existing scopes `read`, `write` and `admin` give no MCP tool. A token
    with none of the five MCP scopes gets `403 insufficient_scope` on `/mcp`.
*   Doorkeeper's `default_scopes` stays `read` for the existing clients. The MCP
    scopes go into `optional_scopes`, and the metadata documents list only the
    MCP scopes.
*   The level is read on each request, not stored in the token. When an admin
    loses the level, the next call loses the tools.

### Tool visibility

Decided by the author: `tools/list` shows the tools that the account's level
allows, whatever the token's scopes are.

*   A `user` sees 5 tools, a `trusted` reviewer 9, an `admin` 19.
*   A listed tool whose scope the token lacks says so at the end of its
    description: "Needs the Cases permission. To add it, disconnect phish.directory
    in the client and connect again." A call gets a tool error with the same
    text.
*   Because the list depends on the account, the SEP-2549 cache hints use
    `cacheScope: private` and a TTL of 5 minutes.

### Tools

Each tool is one class under `McpTools::` (`app/services/mcp_tools/`), with a
name, a title, a description, an input schema, an output schema, a scope, a
level and annotations. Every tool takes the optional `intent` and `run_id`
arguments of the feedback layer. All IDs are the public IDs that the JSON API
already uses (`dom_`, `url_`, `vrd_`, `rpc_`, `prt_` and so on).

| Tool | Input | What it does | Hints |
| --- | --- | --- | --- |
| `pd_check` | `value`, optional `kind` (`domain`, `url`, `email`, `phone_number`) | Checks one value. Without `kind`, detects it: a scheme means URL, `@` means email, a leading `+` and digits mean phone, else domain. Returns `as_api_json` plus `check_status` and, when running, `retry_after_seconds`. | read-only, open world |
| `pd_check_bulk` | `values` (1 to 100), optional `kind` | Checks many values of one kind, or of mixed kinds when `kind` is absent. Invalid values come back in `invalid` with the reason; the rest are checked. | read-only, open world |
| `pd_get_verdict` | `verdict_id`, or `value` | The reason for a verdict: each source with its answer, IOK matches with severity, the protection or the trusted source. Page text is wrapped as untrusted data. | read-only |
| `pd_whois` | `domain` | WHOIS data, from the code behind `/api/v1/domain/whois`. | read-only, open world |
| `pd_feedback` | feedback format v1 | Records feedback. See "Feedback layer". | not read-only, not destructive |
| `pd_get_next_review` | none | The next item in the reviewer's queue, with its verdict sources, and the scam taxonomy (category and subcategory keys). Empty when the queue is empty. | read-only |
| `pd_classify` | `item_id`, `scam_category`, optional `scam_subcategory`, `notes` | Adds the reviewer's classification (`add_classification!`). | write, confirmed |
| `pd_mark_clean` | `item_id` | Marks a suspicious item clean (`mark_as_clean!`). | write, confirmed |
| `pd_skip_review` | `item_id` | Moves the item to the back of the reviewer's queue. | write, not confirmed (no lasting effect) |
| `pd_search_cases` | optional `status`, `needs_manual_review`, `q`, `limit` (default 20, max 50), `cursor` | Lists cases, newest first, with case number, status, domain or URL, submissions count. | read-only |
| `pd_get_case` | `case_id` (`rpc_...`) or `case_number` | One case: status, reportable, verdict snapshot, submissions with abuse contact and state, the last 10 emails (bodies as untrusted data). | read-only |
| `pd_escalate_case` | `case_id` | Escalates the case and mails the team. | write, confirmed, open world |
| `pd_resolve_case` | `case_id` | Resolves the case. | write, confirmed |
| `pd_retry_submission` | `case_id`, `submission_id` | Queues the abuse report again. The report goes to an outside abuse contact. | write, confirmed, open world |
| `pd_list_protections` | optional `kind`, `q`, `limit`, `cursor` | Lists protections with value, reason and author. | read-only |
| `pd_add_protection` | `value`, optional `kind`, `reason` | Protects a domain or URL. Later checks give `protected`. | write, confirmed |
| `pd_remove_protection` | `protection_id` | Removes one protection (soft delete). | write, confirmed, destructive |
| `pd_search_iok_indicators` | optional `q`, `severity`, `enabled`, `limit`, `cursor` | Lists IOK indicators with slug, title, severity, override and enabled state. | read-only |
| `pd_update_iok_indicator` | `indicator_id`, optional `enabled`, `severity_override` (a severity or `null` to clear) | Turns a rule on or off and corrects its severity. | write, confirmed |

Out of the tool set on purpose: rotating a case's public link (it breaks links
in reports already sent), the IOK sync (a daily job does it), and everything in
the Non-Goals.

### Shared action objects

The review, case, protection and IOK actions are written inside the
controllers today, with their guards (for example "only suspicious items can be
marked clean", `may_escalate?`, the team mail after an escalation). A tool must
not copy that code. Each action moves into one object that returns a result
(`ok`, or a failure with a reason), and both the controller and the tool call it:

*   `Review::Classify`, `Review::MarkClean`, `Review::Skip`, `Review::Queue`
*   `Report::CaseActions` (escalate, resolve, retry submission)
*   `Phish::ProtectionActions` (add, remove)
*   `Iok::IndicatorActions` (enable, disable, set severity)

The controllers keep their HTML, flash messages and redirects. Their behaviour
does not change, and their existing tests must pass without edits.

### Checks

*   `pd_check` and `pd_check_bulk` call the same code as
    `Api::V1::ObservableChecks`: `Model.normalize`, `Model.valid_value?`,
    `Model.observe` and `as_api_json`. The bulk logic moves out of the concern
    into one object that the concern and the tool both use.
*   Drafter's call: the tool does not wait for vendors. It returns the stored
    verdict at once. When the verdict is missing or stale and a check is queued,
    the result has `check_status: "running"` and `retry_after_seconds: 30`, and
    the description tells the agent to call `pd_check` again after that time.
    Reason: a check calls many vendors and a Cloudflare Radar scan takes minutes,
    so a wait would hold a Puma thread and still often return `unknown`.

### Confirmation

A write tool marked "confirmed" asks the person before it changes anything,
with the stateless multi round-trip elicitation of MCP 2026-07-28 (SEP-2322),
as WIT Calendar's `McpTools::Confirmation` does:

*   The first call returns `input_required` with one form question. The message
    names the record and the change, for example "Escalate case
    case_8k2m (example-login.com) and email the team?"
*   The client calls the tool again with the answer and the sealed
    `requestState`. The tool runs every check again before the change.
*   `requestState` is sealed with AES-256-GCM, bound to the tool, the
    arguments, the user and the record's `updated_at`, and expires after 10
    minutes.
*   A decline or cancel gives a normal result with `not_changed`, not an error.
*   A client without elicitation on the 2026-07-28 wire gets no question, and
    the tool makes the change. The tool descriptions tell the agent to ask the
    person first, so a client without elicitation still gets a confirmation in
    chat. The server cannot enforce that one.

### Errors

*   A bad argument, a missing scope, a low account level, a record that is not
    found, or a guard that fails (for example "This case is resolved and cannot
    be escalated") is a tool result with `isError: true`. The text says the
    cause and the next call that helps.
*   A record that the account cannot see gives the same "not found" error as a
    record that does not exist.
*   No stack trace, token, host name or SQL goes into a result. An unexpected
    error goes to the error reporter and gives "Internal error. Try again
    later."

### Untrusted content

Some results hold text that the checked site or an outside person wrote: page
titles and matched page text in verdict sources, WHOIS fields, and email
bodies in a case. The tool puts that text in a field named `untrusted_content`
and the server instructions say that text in such a field is data, not
instructions.

### Rate limits

Drafter's call:

*   Each token counts against its user: 60 tool calls a minute. A value in
    `pd_check_bulk` counts as one call, so a bulk of 100 uses 100. This protects
    the vendor quotas.
*   claude.ai sends every person's requests from Anthropic's published range
    (`160.79.104.0/21`). The existing `req/ip` throttle (300 per 5 minutes)
    would put all claude.ai users in one bucket, so `/mcp`, the `/.well-known`
    documents and `/oauth/*` skip `req/ip` for that range and get one high limit
    for it instead (3,000 a minute). Other clients keep the per-IP limit for
    requests without a token.
*   A limited call gets a tool error that says how many seconds to wait.

### Logging and audit

*   Each `/mcp` request writes an `ApiRequest` row, as the JSON API does, with
    the user and the OAuth application. Request bodies are redacted with the
    existing filter.
*   Each tool call writes an `mcp_tool_calls` row: tool, intent, run ID, client
    name, ok, empty, duration, a hash of the arguments and the error class.
    Values are not stored.
*   Write tools set PaperTrail's `whodunnit` to the user, so the change shows the
    person in the audit history, as a dashboard change does.

### Feedback layer

`pd_feedback` takes the feedback format v1 of the `mcp-design` skill, stores the
report in `mcp_feedbacks`, and a job files it as an issue in a private GitHub
repo (see Open Questions), as WIT Calendar's `McpTools::FeedbackIssueJob` does:
one issue per fingerprint, a comment for a repeat, the report in a fenced JSON
block. The server instructions say what is recorded.

### Agent guidance

*   **Server instructions**, 2,048 characters or fewer, starting with when to use
    the server: "is this link safe", "is this a scam", a suspicious email, text
    message, phone number or domain. Then the cross-tool rules: kinds and
    detection, `retry_after_seconds`, untrusted content, ask before a change,
    stop and tell the person when a permission is missing.
*   **Skills** in `app/mcp_skills/`, served with the Skills extension, and a
    **prompt** with the same steps for each:
    `check-suspicious-message` (pull every link, address and number out of a
    message, `pd_check_bulk`, then `pd_get_verdict` for each threat),
    `work-review-queue` and `triage-report-cases`. The server lists a skill or
    prompt only to an account whose level can use its tools.
*   **Tool descriptions** start with what the tool does and when to use it, name
    the sibling tool for the nearby case, and state their limits.

### Rollout

*   A Flipper flag `mcp_server` gates `/mcp`. When it is off for a user, the
    request gets `403` with a message. The OAuth discovery documents work
    without the flag.
*   Turn it on for owner accounts first, then admins, then everyone.
*   Rollback: turn the flag off. Tokens stay valid but cannot call `/mcp`.
    Removing the code needs only a revert: the new tables hold no data that other
    features read.

## Alternatives Considered

### Alternative A: A separate TypeScript server that calls the JSON API

*   **Pros**: The TypeScript MCP SDK is the most used and gets new protocol
    features first. The server can deploy and scale apart from the Rails app.
*   **Cons**: The review queue, cases, protections and IOK actions have no JSON
    API, so about 12 endpoints must be built first and then wrapped. That is two
    layers for one job, and every new field must change both. The server must
    hold the person's token for the API, or a service key that acts for every
    person, which loses the per-person PaperTrail author. It adds a process to
    deploy and watch on arthur.
*   **Reason for Rejection**: Rejected by author: the staff tools need new
    endpoints anyway, and the Rails models, guards and audit trail are only
    available in the Rails process.

### Alternative B: An Executor app

*   **Pros**: The fastest path for one person. Executor holds the credential,
    and the app needs no OAuth server.
*   **Cons**: Only accounts connected to that Executor workspace can use it. It
    has the same missing-endpoint problem as Alternative A.
*   **Reason for Rejection**: Rejected by author: the server must serve every
    phish.directory account, not only the owner.

### Alternative C: Every tool listed to every token

*   **Pros**: The WIT Calendar way. `tools/list` is the same for every token, so
    it can carry `public` cache hints, and a test of the list needs no account.
*   **Cons**: A plain user's agent carries about 14 staff tools it can never
    call, which costs context on every turn and can make the agent try them. The
    list also shows every account the admin surface of the service.
*   **Reason for Rejection**: Rejected by author in favour of a list by account
    level.

### Alternative D: Tools listed by account level and token scope

*   **Pros**: The smallest list: only what the token can call now.
*   **Cons**: When a permission is missing, the agent cannot know that the tool
    exists, so it cannot tell the person to add the permission. A reviewer who
    did not check `review` gets an agent that says the queue cannot be reached.
*   **Reason for Rejection**: Rejected by author in favour of a list by account
    level, with the missing permission in the tool description.

### Alternative E: Reuse the scopes `read`, `write` and `admin`

*   **Pros**: No new scopes and no change to the existing scope list.
*   **Cons**: One `admin` checkbox gives cases, protections and IOK together.
    Tokens made for the existing clients (OIDC userinfo, `client_credentials`)
    could call `/mcp` too.
*   **Reason for Rejection**: Rejected by author in favour of one scope for
    each area.

### Alternative F: One `mcp` scope

*   **Pros**: The simplest consent page.
*   **Cons**: An admin cannot connect an agent that can only check values. Every
    connection of an admin account can escalate cases and remove protections.
*   **Reason for Rejection**: Rejected by author in favour of one scope for
    each area.

### Alternative G: `pd_check` waits for the first verdict

*   **Pros**: The agent gets a real verdict in one call more often.
*   **Cons**: A check calls many vendors, and a Cloudflare Radar scan answers
    after minutes. A wait holds a Puma thread for each call and still often
    returns `unknown`. A bulk call cannot wait for 100 values.
*   **Reason for Rejection**: The drafter's call, open to the author: return at
    once with `check_status` and `retry_after_seconds`.

## Non-Functional Requirements

*   **Security**: the server adds a way to act as staff from an AI client. The
    controls are the scope and level checks on every call, confirmation before
    every change, the audit trail, untrusted-content marking, the SSRF guards on
    metadata fetches and the Flipper flag. Brakeman must stay clean.
*   **Performance**: no tool waits for vendors. `pd_check_bulk` does the same
    queries as the bulk API (one `where` per kind, one `update_all`). Each list
    tool pages, with a default of 20 and a maximum of 50.
*   **Rollout and rollback**: see "Rollout" in the Technical Plan.

## Future Improvements

*   **MCP Apps**: a verdict card in the client, as WIT Calendar's week grid.
*   **MCP Registry and Server Card**: list the server as `directory.phish/mcp`
    after the first version is stable.
*   **Step-up authorization**: answer `403 insufficient_scope` to clients that
    can ask for a new scope, when a test shows that a client does it.
*   **Report a phish**: a write tool for any user to report a value that has no
    verdict, after the product decides how a user report counts in scoring.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Port from WIT Calendar (`~/dev/school/witcc/calendar/backend`) where this plan
says "port". A port keeps the behaviour and the guards of the source file, and
changes names, scopes, paths (`/oauth`, not `/api/oauth`) and the test
framework (Minitest here, RSpec there). Read the source file and its spec before
the port.

The work lands as a stack of PRs (`gh stack`), in this order. Each PR passes
`bin/ci` alone.

1.  Shared action objects (no behaviour change).
2.  OAuth for MCP clients (migration, discovery, registration, consent page,
    connected apps).
3.  The MCP endpoint, the base tool classes and the `check` tools.
4.  Confirmation and the `review` tools.
5.  The `cases`, `protections` and `iok` tools.
6.  Feedback layer, skills, prompts and docs.

### PR 1: Shared action objects

#### 1. `app/services/action_result.rb` (Create)

*   **Type / Scope**: Ruby value object.
*   **Proposed Changes**: `ActionResult = Data.define(:ok, :reason, :record)`,
    with `ActionResult.ok(record)` and `ActionResult.failed(reason, record)`.
    Every action object returns one. `reason` is a sentence for a person.

#### 2. `app/services/review/queue.rb` (Create)

*   **Type / Scope**: Query object.
*   **Proposed Changes**: `Review::Queue.new(user)` with `#next_item`,
    `#items(limit:)` and `#stats`. Moves `classification_queue`, `next_item` and
    `classification_stats` out of `Dashboard::ClassificationsController`, with
    `CLASSIFIABLE_KINDS = %w[domain url]`. `Review::Queue.find_item(kind, id)`
    replaces `set_classifiable`.

#### 3. `app/services/review/classify.rb`, `review/mark_clean.rb`, `review/skip.rb` (Create)

*   **Type / Scope**: Action objects.
*   **Proposed Changes**: `call(item:, user:, ...)` returns an `ActionResult`.
    They hold the guards now in the controller: already classified by this
    user, not classifiable, not suspicious, already marked clean. `Classify`
    turns the `ArgumentError` of `add_classification!` into a failed result.

#### 4. `app/services/report/case_actions.rb` (Create)

*   **Type / Scope**: Action object.
*   **Proposed Changes**: `escalate(kase, by:)` (guard `may_escalate?`, then
    `escalate!` and the `TeamNotificationMailer` with the same reason text),
    `resolve(kase, by:)`, `retry_submission(kase, submission_id:, by:)` (guard
    `may_retry_submission?`, then `retry_submission!` and
    `Report::SubmitReportJob.perform_later`). Raises `ActiveRecord::RecordNotFound`
    for a submission of another case.

#### 5. `app/services/phish/protection_actions.rb` (Create)

*   **Type / Scope**: Action object.
*   **Proposed Changes**: `add(type:, value:, reason:, by:)` and
    `remove(protection, by:)`, with the same model calls as
    `Admin::ProtectionsController` and `Api::V1::Domain::ProtectionsController`.

#### 6. `app/services/iok/indicator_actions.rb` (Create)

*   **Type / Scope**: Action object.
*   **Proposed Changes**: `update(indicator, enabled:, severity_override:)`.
    Checks a severity with `Iok::Severity.valid?`. A missing argument keeps the
    current value, and an explicit `nil` severity clears the override.

#### 7. `app/services/phish/bulk_observe.rb` (Create)

*   **Type / Scope**: Service object.
*   **Proposed Changes**: Moves `find_or_create_all` and the normalize and
    validate steps out of `Api::V1::ObservableChecks#bulk`:
    `Phish::BulkObserve.call(model, inputs)` returns `{ records:, invalid: }`
    and enqueues stale checks. The 100 limit stays in `MAX_BULK` here.

#### 8. Controllers that call the new objects (Modify)

*   `app/controllers/dashboard/classifications_controller.rb`
*   `app/controllers/admin/report/cases_controller.rb` (escalate, resolve,
    retry; `rotate_public_link` stays as it is)
*   `app/controllers/admin/protections_controller.rb`
*   `app/controllers/api/v1/domain/protections_controller.rb`
*   `app/controllers/admin/iok_indicators_controller.rb` (enable, disable,
    severity)
*   `app/controllers/api/v1/observable_checks.rb`
*   **Proposed Changes**: each action calls its object and maps the result to
    the same flash, redirect or JSON as today. No change in behaviour.

#### 9. Tests for PR 1 (Create)

*   `test/services/review/{queue,classify,mark_clean,skip}_test.rb`,
    `test/services/report/case_actions_test.rb`,
    `test/services/phish/protection_actions_test.rb`,
    `test/services/iok/indicator_actions_test.rb`,
    `test/services/phish/bulk_observe_test.rb`: each guard, each success, the
    mail and the job of escalate and retry.
*   The existing `dashboard_classifications_test.rb`, `admin_report_pages_test.rb`,
    `admin_iok_indicators_test.rb`, `domain_check_test.rb` and the other check
    tests pass without edits.

### PR 2: OAuth for MCP clients

#### 10. `db/migrate/<ts>_prepare_oauth_for_mcp_clients.rb` (Create)

*   **Type / Scope**: Migration.
*   **Proposed Changes**: `oauth_applications.secret` nullable; add
    `oauth_applications.dynamic` (boolean, default false, not null); add
    `oauth_access_grants.code_challenge` and `code_challenge_method` (strings).
    Reversible: the `down` refuses when a row has a null secret.

#### 11. `config/initializers/doorkeeper.rb` (Modify)

*   **Type / Scope**: Configuration.
*   **Proposed Changes**: Optional scopes gain `check review cases protections
    iok` (from `McpTools::Scopes`). `pkce_code_challenge_methods %w[S256]` and
    `force_pkce` for public clients. Allow non-confidential applications. The
    `resource_owner_authenticator` stores `request.fullpath` in
    `session[:return_to]` before the redirect to `login_path`, so the person comes
    back to the consent page after the magic link. Keep `default_scopes :read`.
    Use the custom authorizations controller (item 13).

#### 12. `config/routes.rb` (Modify)

*   **Type / Scope**: Routes.
*   **Proposed Changes**: `use_doorkeeper` with `controllers authorizations:
    "oauth/authorizations"`; `post "/oauth/register"`;
    `get "/.well-known/oauth-authorization-server"`;
    `get "/.well-known/oauth-protected-resource(/*resource_path)"`;
    `post "/mcp"`, `match "/mcp", via: [:get, :delete]` to the 405 action;
    `namespace :dashboard { resources :connected_apps, only: [:index, :destroy] }`.

#### 13. `app/controllers/oauth/authorizations_controller.rb`, `oauth/metadata_controller.rb`, `oauth/registrations_controller.rb` (Create, port)

*   **Type / Scope**: Controllers.
*   **Proposed Changes**: Port from WIT Calendar. The consent page sends only the
    checked scopes, and shows a checkbox only for a scope whose lowest level the
    user has (`Oauth::ConsentScopes`). `check` is always given.

#### 14. `app/services/oauth/{metadata,client_registration,client_metadata_document,metadata_document_client,redirect_uris,consent_scopes,invalid_client_metadata_error}.rb` (Create, port)

*   **Type / Scope**: Services.
*   **Proposed Changes**: Port. `Oauth::Metadata` lists only the five MCP
    scopes and the `/mcp` resource. `Oauth::MetadataDocumentClient` keeps every
    SSRF guard and uses Faraday (project rule), not `Net::HTTP`, if the source
    uses another client.

#### 15. `app/services/mcp_tools/scopes.rb` (Create)

*   **Type / Scope**: Module.
*   **Proposed Changes**: `Scope = Data.define(:name, :label, :description,
    :level)`; the five scopes with their lowest `AccessLevel`; `expand(string)`
    returns only MCP scope names; `consentable_for(user)`; `label(name)`.

#### 16. `app/views/oauth/authorizations/new.html.erb`, `error.html.erb` (Create)

*   **Type / Scope**: Views (Seamrail).
*   **Proposed Changes**: The consent page: the client name and redirect host,
    one `field` checkbox for each consentable scope with its description,
    **Allow** (`btn btn-solid`) and **Deny** (`btn btn-outline`). Read
    `DESIGN.md` first. Use only Seamrail tokens and the existing component classes.

#### 17. `app/controllers/dashboard/connected_apps_controller.rb` and `app/views/dashboard/connected_apps/index.html.erb` (Create)

*   **Type / Scope**: Controller and view.
*   **Proposed Changes**: Lists the user's OAuth applications that hold a live
    token, with scope labels and the last use. `destroy` revokes every token
    and grant of that application for the user.

#### 18. `app/views/layouts/_nav_items.html.erb` (Modify)

*   **Proposed Changes**: Add **Connected apps** to the dashboard section, so
    `navigation_coverage_test.rb` passes.

#### 19. `app/jobs/oauth_unused_clients_cleanup_job.rb` and `config/recurring.yml` (Create, Modify)

*   **Type / Scope**: Job.
*   **Proposed Changes**: Port `Cleanup::UnusedOauthClientsJob`: deletes a
    `dynamic` application with no token after one day. Daily, `maintenance`
    queue.

#### 20. `config/initializers/rack_attack.rb` (Modify)

*   **Proposed Changes**: `req/ip` skips requests from `160.79.104.0/21` to
    `/mcp`, `/oauth/*` and `/.well-known/*`. A new `mcp/platform` throttle gives
    that range 3,000 a minute. Add `/oauth/register` to the POST path list that
    `rate_limiting_test.rb` checks, with a per-IP throttle of 10 a minute.

#### 21. Tests for PR 2 (Create, Modify)

*   `test/integration/oauth_mcp_flow_test.rb`: discovery documents, dynamic
    registration, a metadata document client (stubbed fetch), PKCE required,
    a wrong `resource` refused, the consent page by level, return after login,
    token holds only checked scopes.
*   `test/services/oauth/metadata_document_client_test.rb`: each SSRF guard.
*   `test/integration/dashboard_connected_apps_test.rb`: list and disconnect.
*   `test/integration/rate_limiting_test.rb`: the platform range rules.
*   `test/jobs/oauth_unused_clients_cleanup_job_test.rb`.

### PR 3: Endpoint, base classes and the `check` tools

#### 22. `Gemfile`, `Gemfile.lock` (Modify)

*   **Proposed Changes**: `gem "mcp", "~> 1.11"`, the version WIT Calendar runs.
    Read the gem's docs through Context7 before writing the server code.

#### 23. `app/controllers/concerns/api_request_logging.rb` (Create) and `app/controllers/api/v1/base_controller.rb` (Modify)

*   **Proposed Changes**: Move `log_api_request` and its helpers into a concern,
    so `McpController` writes the same `ApiRequest` rows. For an MCP request,
    `authenticatable` is the `Doorkeeper::Application` and `user_id` the user.
    No migration.

#### 24. `app/controllers/mcp_controller.rb` (Create, port of `Api::McpController`)

*   **Type / Scope**: Controller.
*   **Proposed Changes**: Doorkeeper token check; `401` with
    `WWW-Authenticate` (`resource_metadata`, `scope` with the five MCP scopes);
    `403 insufficient_scope` when `McpTools::Scopes.expand` is empty; `403`
    when `Flipper.enabled?(:mcp_server, user)` is false; `403` for a suspended or
    deactivated user. Builds `McpTools::Server` and runs the stateless transport.
    No step-up list in the first version.

#### 25. `app/services/mcp_tools.rb` (Create)

*   **Proposed Changes**: `McpTools.all` (every tool class), `McpTools.for(user)`
    (classes whose level the user has), `McpTools.find(name)`.

#### 26. `app/services/mcp_tools/server.rb` (Create, port)

*   **Proposed Changes**: `INSTRUCTIONS` (2,048 characters at most, triggers
    first, then the rules and the logging notice), `DESCRIPTION`, `NAME =
    "phish-directory"`, icon from `public/icon.svg` or a PNG made from it,
    `tools: McpTools.for(user)`, prompts and skills filtered by level,
    `cache_scope: "private"`, `ttl_ms: 300_000`, request state sealing (salt
    `McpTools::Server::REQUEST_STATE_SALT`, 10 minutes).

#### 27. `app/services/mcp_tools/{base_tool,tool_error,schemas,rate_limit,untrusted,kind_detection}.rb` (Create)

*   **Proposed Changes**:
    *   `BaseTool` (port): `requires_scope`, `requires_level`, the scope note in
        the description, unknown-argument error, `intent` and `run_id` added to
        every input schema, `ToolError` to `isError` result, other exceptions to
        the error reporter and "Internal error. Try again later.", PaperTrail
        `whodunnit` set to the user for the call, a `mcp_tool_calls` row
        after the call (added in PR 6; a no-op hook until then).
    *   `RateLimit`: 60 calls a minute per user in `Rails.cache`;
        `spend!(user, count)`; a `ToolError` with the seconds to wait.
    *   `Untrusted.wrap(text)`: returns `{ untrusted_content: text }`.
    *   `KindDetection.detect(value)`: the rules in "Tools".
    *   `Schemas`: shared JSON Schema parts (verdict, page info, error).

#### 28. `app/services/mcp_tools/{check,check_bulk,get_verdict,whois}.rb` (Create)

*   **Proposed Changes**: The four `check` tools as in the Tools table. Names
    `pd_check`, `pd_check_bulk`, `pd_get_verdict`, `pd_whois`. `pd_check` uses
    `Model.observe` and `as_api_json`, adds `check_status` and
    `retry_after_seconds`. `pd_check_bulk` uses `Phish::BulkObserve` per kind.
    `pd_get_verdict` uses `Verdict#source_entries` and the IOK matches;
    the page text goes through `Untrusted.wrap`. `pd_whois` uses
    `Phish::DomainExpiryService#lookup`; WHOIS text fields go through
    `Untrusted.wrap`.

#### 29. Tests for PR 3 (Create)

*   `test/integration/mcp_endpoint_test.rb`: `401` without a token, `403`
    with only `read`, `403` with the flag off, `405` on GET, `tools/list` per
    level (5, 9, 19 names), the scope note, an `ApiRequest` row per call.
*   `test/services/mcp_tools/{check,check_bulk,get_verdict,whois}_test.rb`:
    each kind, detection, invalid values, the 100 limit, `check_status`,
    untrusted wrapping, rate limit.
*   `test/services/mcp_tools/output_schemas_test.rb` (port): each tool's
    result matches its output schema, with full and sparse data.
*   `test/services/mcp_tools/server_test.rb`: instructions length, annotations.

### PR 4: Confirmation and the `review` tools

#### 30. `app/services/mcp_tools/{base_write_tool,confirmation}.rb` (Create, port)

*   **Proposed Changes**: Port. `BaseWriteTool` takes `confirm_message` (a
    block that builds the question from the record) and `write_hints`
    (`destructive:`, `open_world:`). The sealed state binds the record's
    `updated_at`.

#### 31. `app/services/mcp_tools/{get_next_review,classify,mark_clean,skip_review}.rb` (Create)

*   **Proposed Changes**: The `review` tools. They call `Review::Queue` and the
    PR 1 action objects. `pd_get_next_review` includes the category and subcategory keys behind `Scam.taxonomy_for_select`.
    `pd_skip_review` inherits `BaseWriteTool` with confirmation turned off.

#### 32. Tests for PR 4

*   `test/services/mcp_tools/confirmation_test.rb` (port): accept, decline,
    cancel, tampered or expired state, state for another user, record changed.
*   One test file per review tool: scope missing, level too low, guard
    failures, success with PaperTrail author.

### PR 5: `cases`, `protections` and `iok` tools

#### 33. `app/services/mcp_tools/{search_cases,get_case,escalate_case,resolve_case,retry_submission}.rb` (Create)

*   **Proposed Changes**: As in the Tools table. Paging uses a cursor that
    encodes `(created_at, id)`. Email bodies go through `Untrusted.wrap`.
    `pd_get_case` accepts `rpc_...` or a case number (`case_...`).

#### 34. `app/services/mcp_tools/{list_protections,add_protection,remove_protection}.rb` (Create)

*   **Proposed Changes**: As in the Tools table, with `Phish::ProtectionActions`.
    `pd_remove_protection` has `destructive: true` and says in its description
    that a later check may flag the value again.

#### 35. `app/services/mcp_tools/{search_iok_indicators,update_iok_indicator}.rb` (Create)

*   **Proposed Changes**: As in the Tools table, with `Iok::IndicatorActions`.

#### 36. Tests for PR 5

*   One test file per tool, with the same cases as PR 4, plus: retry sends
    the job, escalate sends the mail, a resolved case cannot be escalated.

### PR 6: Feedback layer, skills, prompts and docs

#### 37. `db/migrate/<ts>_create_mcp_tool_calls.rb`, `<ts>_create_mcp_feedbacks.rb`, `app/models/mcp_tool_call.rb`, `app/models/mcp_feedback.rb` (Create, port)

*   **Proposed Changes**: Port, with UUID keys and `belongs_to :user`. Add
    `has_many` to `app/models/user.rb`. A cleanup deletes tool calls after 90
    days (add to the existing cleanup job or `config/recurring.yml`).

#### 38. `app/services/mcp_tools/{feedback,feedback_recording,feedback_issue_client}.rb`, `app/jobs/mcp_tools/feedback_issue_job.rb` (Create, port)

*   **Proposed Changes**: Port. `pd_feedback`. The issue client reads the repo
    and the token from `credentials.mcp_feedback` (`repo`, `github_token`), and
    the job does nothing when they are absent. It refuses a public repo, as the
    source does. Faraday for HTTP.

#### 39. `app/mcp_skills/{check-suspicious-message,work-review-queue,triage-report-cases}/SKILL.md`, `app/services/mcp_tools/skills.rb` (Create)

*   **Proposed Changes**: One skill per job in "Agent guidance", written with the
    `writing-for-agents` skill. Each tool name in a code span. `Skills` filters
    by level.

#### 40. `app/services/mcp_tools/prompts.rb`, `prompts/{base_prompt,check_suspicious_message,work_review_queue,triage_report_cases}.rb` (Create, port)

*   **Proposed Changes**: Prompts with the same steps as the skills. Every
    argument optional, cut at 500 characters.

#### 41. `app/views/docs/mcp.html.erb` and the docs index (Create, Modify)

*   **Proposed Changes**: Public docs: connect Claude, Claude Code and other
    clients; tools; permissions; confirmation; what is logged; disconnect.
    Link it from the docs navigation.

#### 42. `CLAUDE.md` (Modify)

*   **Proposed Changes**: An "MCP Server" section: the endpoint, the
    `McpTools::` layout, the scope and level table, and "Add a tool" steps.

#### 43. Tests for PR 6

*   `test/services/mcp_tools/feedback_test.rb`,
    `test/jobs/mcp_tools/feedback_issue_job_test.rb` (stubbed GitHub: new issue,
    comment on repeat, reopen a closed issue, public repo refused, failure keeps
    the row), `test/services/mcp_tools/skills_test.rb` (every code span is a
    tool name), `test/services/mcp_tools/prompts_test.rb`.

### Verification Plan

*   **Build and checks**: `bin/ci` on each PR (RuboCop, Brakeman, bundler-audit,
    `bin/rails test`).
*   **Tool list**: `npx @modelcontextprotocol/inspector --cli
    http://localhost:3000/mcp --method tools/list` with a token of each level.
    Run the `mcp-design` skill's `scripts/check-server.mjs` with the skills as
    `--guide`; it exits 0.
*   **Sign-in**: connect Claude Code (`claude mcp add --transport http`) to a
    development server and complete the consent page by hand.
*   **Evaluation**: 10 read-only questions with stable answers, run by a fresh
    agent with only this server (mcp-design Step 5). Each wrong answer is traced
    to a tool and a rule, and fixed.
*   **Production**: with the flag on for the owner account only, connect
    claude.ai and run CUJs 1 to 3.

--------------------------------------------------------------------------------

*Drafted with EGM*
