# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & Development Commands

```bash
# Full development environment (web + CSS watcher + background jobs)
bin/dev

# Individual components
bin/rails server                    # Web server only
bin/rails solid_queue:start         # Background job worker
bin/rails tailwindcss:watch         # CSS watcher

# Setup
bin/setup                           # Install deps + prepare database
bin/setup --reset                   # Reset database from scratch

# Testing
bin/rails test                      # All tests
bin/rails test test/models/user_test.rb           # Single file
bin/rails test test/models/user_test.rb:42        # Single test by line

# Code quality (all run via bin/ci)
bin/rubocop                         # Ruby style (Rails Omakase)
bin/brakeman --quiet --no-pager     # Security analysis
bin/bundler-audit                   # Gem vulnerability audit
bin/ci                              # Run all checks
```

## Architecture

**Rails 8.1 Hybrid Application** - Serves both web UI and JSON API.

### Key Technical Decisions
- **Primary Keys**: UUID everywhere with Base62-encoded public IDs (e.g., `usr_4k8xJm2pN9qW`)
- **User Auth**: Magic links only (passwordless) → `User::Session` records
- **API Auth**: User keys (`pdat_*` prefix) or service keys (no prefix)
- **Encryption**: Lockbox for at-rest encryption, BlindIndex for searchable encrypted fields
- **Background Jobs**: Solid Queue, two workers over seven queues (see Job Queues)
- **State Machines**: AASM for User, Service, Service::Key states
- **Soft Deletes**: Discard gem via `SoftDeletable` concern
- **Audit Logging**: Paper Trail for model changes

### Core Patterns

**Public IDs**: All major models use `PublicIdentifiable` concern for API-friendly IDs:
```ruby
class User < ApplicationRecord
  include PublicIdentifiable
  set_public_id_prefix "usr"  # → user.public_id = "usr_4k8xJm2pN9qW"
end
```

**Phishing Detection Flow**:
Domains, URLs, emails and phone numbers are all "kinds", and every kind works the same way.
1. API request → `Api::V1::ObservableChecks#check` (shared by the domain, url, email and phone controllers)
2. `Model.find_or_create_for(value)`, then `record.enqueue_check` when the verdict is missing or older than 4 hours
3. `PhishCheckJob(kind, id)` calls `record.check!`
4. `Phish::AggregatorService#check(model, value)` asks the kind's `DEFAULT_SERVICES` at once, through `model.vendor_check_method`
5. `Phish::Scoring` turns the answers into one verdict: authoritative sources (Fish Fish, Sinking Yachts) first, then the weighted vote
6. `record.record_check!` stores the `Verdict`. An `unknown` result never replaces a real verdict
7. Rate-limited vendors get a `PhishServiceRetryJob`, which calls `record.recheck!(service)`.
   A record gets one waiting retry per vendor. A vendor that cannot answer within an hour
   (`PhishServiceRetryJob::MAX_WAIT`, for example a used-up daily quota) gets none: the next
   check of the stale verdict asks it again
   A vendor that answers with a pending scan (Cloudflare Radar) gets a `PhishScanCollectJob`, which reads the scan a few minutes later and calls `record.recheck!(service, answer:)`. A late answer that learned nothing or that the verdict already holds writes nothing, and a late scan may not lower the verdict
8. A phishing outcome calls `record.after_phishing_verdict` (webhooks, auto-reporting)

**Kinds** (`app/models/concerns/phish/observable.rb`):
- `Phish::Observable.kinds` maps the kind name ("domain", "url", "email", "phone_number") to its model.
- Each model declares `observes :attribute, check_with: :vendor_method`, its `normalizes` rule and `valid_value?`.
- `Model.normalize(value)` and `Model.valid_value?(value)` are the only normalization and validation. Controllers, jobs, feeds and the dashboard all use them.
- `record.record_trusted_verdict!` is how a trusted source sets a verdict.
- Adding, removing or editing a `Phish::Protection` queues a `ProtectionRefreshJob`, which queues a `PhishCheckJob` for each record it covers (for a URL also the shortened URLs that lead to it), so the verdict changes at once. `check!` and `recheck!` ask no vendor for a protected record, and both follow the protection as it is when the answer is written. A `protected` verdict survives an `unknown` check only while the protection exists.

**Service Layer** (`app/services/phish/`):
- `BaseService`: Faraday client (`connection`), one error set (`ServiceError`, `RateLimitError`, `NotFoundError`, `AuthenticationError`), rate limits, credentials (`api_key!`) and `import_domain` for feeds
- Vendor services extend BaseService and implement `check_domain`, `check_url`, `check_email` or `check_phone`
- `ServiceFactory`: every vendor by name
- `AggregatorService`: asks the vendors of a kind and scores the answers
- `Scoring`: the scoring algorithm and its `scoring` credentials

**IOK Detection** (`app/services/iok/`):
Local phishing kit fingerprinting. Unlike the other services, `Phish::IokService`
calls no vendor API: it fetches the page itself and evaluates the synced rule
corpus against it.
- `Iok::Indicator`: one synced rule, written by `IokSyncJob` (daily)
- `Iok::SyncService`: pulls `indicators/*.yml` from `phish-report/IOK`
- `Iok::Rule` / `Iok::Condition`: the Sigma matcher and its condition parser
- `Iok::PageSnapshot`: fetches a URL into the fields a rule matches on
- `Iok::RuleSet`: compiles the enabled indicators once per process
- `Iok::Severity`: what a match means, derived from the rule's level and tags
- Local rules we wrote live in `db/iok/local/*.yml`, with `source: "local"`
- Admin: `/admin/iok_indicators` (browse, disable, change severity, sync now)

Nothing matching reports `unknown` with zero confidence, never `clean`, because
the corpus only covers kits somebody has written a rule for.

Not every rule is a phishing verdict, so severity decides what a match reports:

| Severity | Verdict | Confidence | Example |
|---|---|---|---|
| `malicious` | `phishing` | 0.9 | a kit fingerprint, the default |
| `suspicious` | `suspicious` | 0.5 | `cloaking`, `anti-analysis`, `cloning` |
| `informational` | none | 0.0 | `website_builder`, `template_service` |

`webflow-website-creator` matches every Webflow site there is, so an
identification rule must never produce a verdict on its own. Severity is
recomputed on every sync; an admin correction lives in `severity_override` and
survives.

**Job Queues** (`ApplicationJob`, workers in `config/queue.yml`):
1. `critical` - Security incidents, ops alerts
2. `webhooks` - External notifications
3. `emails` - Mail that users wait for
4. `maintenance` - Feed syncs, cleanup jobs
5. `default` - Phish checks (`PhishCheckJob` runs at priority 5)
6. `reports` - Report cases, submissions, PDFs (slow)
7. `low_priority` - Retries, background processing (`PhishServiceRetryJob` runs at priority 10)

Two workers run them. The first takes only queues 1 to 5, in that order, so a
report or retry backlog cannot hold up checks and feed syncs. The second takes
every queue by priority and then age, and runs `JOB_CONCURRENCY` processes.

### Directory Structure

```
app/
├── controllers/
│   ├── admin/              # Admin CRUD (users, services, webhooks)
│   ├── api/v1/             # JSON API endpoints
│   │   ├── base_controller.rb  # Dual auth (user/service), request logging
│   │   ├── domain/         # Domain checking
│   │   ├── url/            # URL checking
│   │   └── user/           # Current user
│   └── dashboard/          # User dashboard
├── models/
│   ├── concerns/
│   │   ├── public_identifiable.rb  # Prefixed public IDs
│   │   ├── soft_deletable.rb       # Discard-based soft delete
│   │   └── phish/observable.rb     # What every checked kind shares
│   ├── user.rb             # AASM: active/suspended/deactivated
│   ├── user/session.rb     # Encrypted session tokens
│   ├── service.rb          # External services
│   ├── service/            # Key, KeyUsage, Webhook
│   ├── phish/              # Domain, Url, Email, PhoneNumber, Tld, Protection
│   └── verdict.rb          # Classifications: phishing/suspicious/clean/unknown/protected
├── services/
│   └── phish/
│       ├── base_service.rb         # HTTP client, error handling
│       ├── aggregator_service.rb   # Multi-service orchestration
│       ├── scoring.rb              # One verdict from many answers
│       └── *_service.rb            # Individual detection services
└── jobs/
    ├── phish_check_job.rb  # Checks one record of any kind
    ├── *_sync_job.rb       # Feed syncing jobs
    └── *_cleanup_job.rb    # Maintenance jobs
```

## API Endpoints

### Public
- `GET /api/v1/health`

### User Auth Required (pdat_* keys)
- `GET/POST /api/v1/domain/check` - Single domain
- `GET/POST /api/v1/domain/bulk` - Multiple domains (max 100)
- `GET/POST /api/v1/url/check` - Single URL
- `GET/POST /api/v1/url/bulk` - Multiple URLs (max 100)
- `GET/POST /api/v1/email/check` and `/bulk` - Emails
- `GET/POST /api/v1/phone/check` and `/bulk` - Phone numbers (E.164)
- `GET /api/v1/user/me` - Current user

### Service Auth Required
- `POST /api/v1/auth/authenticate` - Verify service key
- `CRUD /api/v1/webhooks` - Webhook management

### Trusted Source Key Required
Service keys flagged `trusted_source` push their own verdicts in, skipping
`AggregatorService`. See `TrustedSourceUpsertService` and `/docs/trusted-sources`.
- `POST /api/v1/source/domains` - Upsert domains + verdicts (max 1000)
- `POST /api/v1/source/urls`
- `POST /api/v1/source/emails`
- `POST /api/v1/source/phone_numbers`

## MCP Server

`POST /mcp` (`McpController`) is a Model Context Protocol server over Streamable HTTP, stateless,
with JSON responses. Clients sign in with OAuth (Doorkeeper): they register themselves at
`/oauth/register` or use a client ID metadata document, and get `dynamic: true` applications. The
spec is `docs/designs/mcp-server.md`, and the public page is `/docs/mcp`.

Layout (`app/services/mcp_tools/`):
- `McpTools.all`: every tool class. `McpTools.for(user)`: the tools in `tools/list` for the person.
- `Server.build`: one server per request, with the tools, prompts and skills of the person, and
  the server instructions (2,048 characters or fewer).
- `BaseTool`: name, description, input and output schema, `requires_scope`, `min_level`. It adds
  the optional `intent` argument and turns `ToolError` and record errors into tool errors.
- `BaseWriteTool` and `Confirmation`: a tool that changes data asks the person to confirm with form
  elicitation on the 2026-07-28 protocol (`with_confirmation(message, unchanged:, version:, target:)`).
  A client that cannot ask gets a tool error with `refusal_url(target)`. `version` is a value that
  the change itself alters and that no later change sets back (not a status that can cycle), so one
  answer cannot make the change twice. A question cuts a value with `label_value`.
- `Scopes`: the five MCP scopes, their consent labels, minimum levels and phases.
- `Schemas`: the shared output schemas.
- `Skills` and `Prompts`: each `app/mcp_skills/<task>/SKILL.md` is a skill (Skills extension) and
  a prompt with the same text. Front matter: `name`, `description`, `min_level`, optional
  `phase: 2`. A code span in a SKILL.md is a tool name only.
- `Feedback` (`pd_feedback`): agents report tool problems to `McpFeedback`. Admins read them,
  grouped by fingerprint, at `/admin/mcp_feedbacks`.

| Scope | Tools | Minimum level | Phase |
| --- | --- | --- | --- |
| `check` (always granted) | `pd_check_value`, `pd_check_values`, `pd_get_verdict`, `pd_get_whois`, `pd_feedback` | `user` | 1 |
| `review` | review queue tools | `trusted` | 2 |
| `cases` | report case tools | `admin` | 2 |
| `protections` | protection tools | `admin` | 2 |
| `iok` | IOK indicator tools | `admin` | 2 |

A tool runs when the token holds its scope and the account level is at or above its minimum.
`tools/list` depends on the level and the phase flag, not on the token's scopes.

Flipper flags (both on for everyone since the launch migration
`20261219230000_enable_mcp_features`; they are kill switches, and the account level decides the
tools):
- `mcp_server`: gates `/mcp` for the person. Off gives `403`. The OAuth pages work without it.
- `mcp_staff_tools`: gates phase 2: the staff tools, their scopes on the consent page and their
  skills.
- A database made from `db/schema.rb` (test, CI) has both off. A test turns on the flag it needs.

Each `/mcp` request with a known user writes one `ApiRequest` row with `mcp_tool` and
`mcp_intent`. Rack::Attack limits `/mcp` per token (`mcp/burst`, `mcp/minute`, `mcp/hour`).

To add a tool:
1. Write the test first in `test/services/mcp_tools/<tool>_test.rb`.
2. Add `app/services/mcp_tools/<tool>.rb`, a `BaseTool` subclass: `tool_name "pd_..."`, `title`,
   a description that says what it does, when to use it, its sibling tool and its limits, then
   `input_schema`, `output_schema`, `annotations`, `requires_scope` and `min_level`. Define
   `perform(**arguments)`, which returns a Hash and raises `ToolError` with the next useful call.
3. Add the class to `McpTools.all`.
4. Add the tool to `test/services/mcp_tools/output_schemas_test.rb` (sparse and full data) and
   fix the tool counts in `mcp_endpoint_test.rb` and `server_test.rb`.
5. Add it to the tools table on `app/views/docs/mcp.html.erb`, and to a skill if a task uses it.

## Configuration

### Required Credentials (`bin/rails credentials:edit`)
```yaml
lockbox:
  master_key: <64-char hex>
blind_index:
  master_key: <64-char hex>

# Optional - services skip if unconfigured
google_safe_browsing:
  api_key: <key>
virustotal:
  api_key: <key>
urlscan:
  api_key: <key>
urldna:
  api_key: <key>
hybrid_analysis:
  api_key: <key>
apivoid:
  api_key: <key>

# Optional - Cloudflare. One custom token serves the URL scanner, the domain
# ranking and abuse reports, so it needs "Account > URL Scanner: Edit",
# "Account > Radar: Read" and "Account > Trust and Safety: Edit". The
# fishfish_scope flag also needs "Account > Workers AI: Read" and "Edit", for Clef 2. Abuse
# reports go out as this account and show under "Submitted by your account".
# The scanner and abuse reports need both keys. Every checked domain
# and URL goes to Cloudflare as an Unlisted scan. A URL keeps its path, but
# loses its user info, query string and fragment, and a clean scan of a URL
# that had a query counts as unknown.
# These credentials are per environment: set them with
# `bin/rails credentials:edit --environment <env>`. The per-environment file
# replaces config/credentials.yml.enc, it does not merge with it.
cloudflare:
  api_token: <token>
  account_id: <account id>

# Optional - abuse report APIs. A contact without its key is skipped.
spamhaus:
  api_key: <bearer token from auth.spamhaus.org/account>
crdf:
  api_key: <token>
chainpatrol:
  api_key: <read and write key>

# Optional - Discord. One bot serves the phishing feed and the report intake.
discord:
  bot_token: <bot token>
  # Phishing feed. Every 10 minutes, PhishingFeedJob sends one message of at
  # most 10 new phishing verdicts to this announcement channel through the
  # bot, and crossposts it to the servers that follow the channel. Discord
  # publishes about 10 messages per hour in a channel, so the job sends 6.
  # It also needs the discord_phishing_feed Flipper flag.
  phishing_feed_channel_id: <id of the #phishing-feed announcement channel>
  # Report intake. DiscordReportIntakeJob reads new posts in the #report
  # forum every 2 minutes, checks their values and replies with the
  # verdicts. It also needs the discord_report_intake Flipper flag.
  guild_id: <server id>
  report_channel_id: <id of the #report forum channel>

# Optional - scoring weights (see credentials for values)
scoring:
  min_confidence: <threshold>
  default_weight: <weight>
  weights: { ... }
```

## Admin & Monitoring

- **Feature Flags**: `/admin/flipper`
  - `discord_phishing_feed`: posts new phishing verdicts to Discord (`PhishingFeedJob`). Only
    verdicts from our own vote with a confidence of 0.8 or more go out. Verdicts from trusted
    sources and from authoritative lists (FishFish, Sinking Yachts) do not. A URL is shown
    without its user info, query string and fragment. Discord setup: give the bot View Channel,
    Send Messages and Embed Links on #phishing-feed. The bot crossposts only its own messages, so
    it does not need Manage Messages.
  - `discord_report_intake`: checks the URLs, domains, emails and E.164 phone numbers in new
    #report forum posts and replies once in each post (`DiscordReportIntakeJob`,
    `Report::Intake`). A post never opens a case by itself: a phishing verdict opens one through
    the normal flow. Posts older than 24 hours, and posts after the third of one author in an
    hour, are recorded as ignored and get no reply. Discord setup: add the bot to the server
    with View Channel, Read Message History and Send Messages in Threads on #report. Turn on the Message Content intent in the
    Developer Portal. Without it, Discord sends the bot empty message text.
  - `fishfish_scope`: sends FishFish (yuri) only the reports in its scope, which is phishing
    that spreads on Discord and chat communities like it (`Report::FishfishScope`). Clef 2 on
    Workers AI (`Phish::ClefService`) reads the URL and the page text and gives the probability
    that the site is in scope. Below 0.5, the submission is skipped and keeps the answer in its
    `response_body`. When Clef cannot answer, the submission fails and is tried again, so no
    unclassified report goes out. With the flag off, every report goes to FishFish. Cloudflare
    setup: add "Account > Workers AI: Read" and "Workers AI: Edit" to the token in
    `cloudflare.api_token`. Both keys under `cloudflare` must belong to the same Cloudflare
    account: a token with the id of a different account answers 401. Before you turn the flag
    on, run `Report::FishfishScope.new(Report::Payload.new(domain: "example.com")).check` in a
    console and see an answer.
- **Background Jobs**: `/admin/jobs` (Mission Control)
- **Analytics**: `/admin/blazer`
- **Console Audits**: `/admin/console_audits`
- **Health**: `/health` (OkComputer)

## Design

This project uses the Seamrail design from `~/dev/designs/seamrail`.

- `DESIGN.md` at the repo root is the design. Read it before you change any UI.
- Use its tokens by name. Do not add a colour, size, radius or font that it does not have.
- When the design does not cover a case, follow its Overview and its Do's and Don'ts, then
  say what you added.
- To change the design, change `~/dev/designs/seamrail/project/` and copy `DESIGN.md` again.

How this app applies it (`app/assets/tailwind/application.css`):

- Light and dark themes follow `prefers-color-scheme`. Every colour is a `--sr-*` property, so a
  class such as `bg-paper` or `text-ink` needs no `dark:` variant.
- App pages use a compact type scale: Tailwind's `text-sm` is the 13px body and `text-2xl` the
  25px page heading. Marketing sizes start at `text-3xl`.
- Two project additions to the design: `text-secondary` (secondary text that passes 4.5:1 in
  both themes, where Seamrail's `muted` does not at 13px), and red text in `ribbon` (light) or
  `seafoam` (dark) through the `link` class and `text-ribbon`, because `brand` fails 4.5:1.
- Status tones live in `ApplicationHelper::TONE_CLASSES`. Seamrail has no status colours, so a
  badge always says its state in words. Only danger is red.
- Component classes: `btn` (+ `btn-solid`, `btn-outline`, `btn-danger`, `btn-ghost`, `btn-sm`),
  `field`, `panel`, `data-table`, `label-mono`, `link`, `tag`, `node-mark`.
- The logo is a hook with the brand node as its eye. Render it with `shared/_logo_mark` in pages.
  Mail uses `public/logo-mark.png` (`layouts/_mailer_wordmark`), the PDF has its own SVG
  (`layouts/_pdf_wordmark`), and `public/icon.svg` is the favicon. Change all four together.

## Code Style

- Use `has_encrypted` for Lockbox (not Rails 8 `encrypts`)
- Prefer Faraday for HTTP clients
- Use AASM for state machines
- Use Paper Trail for audit logging
- Use Tailwind CSS for styling, with the Seamrail tokens above
- Use Discard (`discard`/`undiscard`) for soft deletes

<!-- entire-agent:begin -->
Read .entire/agent-guide.md for this repository's workflow, source inspection, and verification guidance.
@.entire/agent-guide.md
<!-- entire-agent:end -->
