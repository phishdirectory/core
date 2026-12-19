# MCP PR 1: OAuth for MCP clients, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** MCP clients (claude.ai, Claude Code) can register, sign a person in
through a consent page with the five MCP scopes, and get a token. There is no
`/mcp` endpoint yet (PR 2).

**Architecture:** Doorkeeper stays the OAuth server. A port of WIT Calendar's
`Oauth::` code adds discovery, dynamic registration, client ID metadata
documents and the consent page. MCP rules apply only to `dynamic`
applications; every existing application keeps Doorkeeper's normal behaviour.

**Tech Stack:** Rails 8.1, Doorkeeper 5.9.10, Minitest, Rack::Attack, rack-cors.

**Spec:** `docs/designs/mcp-server.md` (revision 3), sections "Sign-in",
"Scopes and account levels", "Rate limits", and Detailed Implementation Plan
items 1 to 14.

**Port source:** `/Users/jsp/dev/school/witcc/calendar/backend` (WIT). Its
tests are RSpec under `spec/`; write the ports as Minitest. WIT's routes are
under `/api/oauth`; here they stay under `/oauth`.

## Global Constraints

- Base: `main` after `fix/oauth-authorize-current-user` (commit `1c0734c`)
  merges. That commit adds `base_controller "ApplicationController"` and the
  return to the consent page after login. If it has not merged, branch from it.
- Make the worktree with `git worktree add --no-track -b feat/mcp-oauth .worktrees/mcp-oauth <base>`.
- Test env in a worktree: `DATABASE_URL=postgresql:///phish_directory_test_mcp_oauth`,
  `LOCKBOX_MASTER_KEY` = 64 zeros, `BLIND_INDEX_MASTER_KEY` = 64 ones, then
  `RAILS_ENV=test bin/rails db:create db:schema:load tailwindcss:build`.
- Lint: `bin/rubocop --cache-root $TMPDIR/rcache`. Security: `bundle exec brakeman --quiet --no-pager`.
- The five MCP scopes, in this order: `check`, `review`, `cases`, `protections`, `iok`.
- Minimum levels: `check` user, `review` trusted, `cases`/`protections`/`iok` admin.
- Phase: `check` is phase 1. The other four are phase 2, gated by Flipper flag
  `mcp_staff_tools` (actor: the user).
- Consent labels: `review` "Review queue", `cases` "Report cases",
  `protections` "Protections", `iok` "IOK indicators". `check` has no checkbox.
- Keep `default_scopes :read`, `access_token_methods`, `access_token_expires_in 2.hours`
  and `grant_flows %w[authorization_code client_credentials]` as they are.
- The `/mcp` resource URL is `"#{issuer}/mcp"`. Build it as a string: the
  route arrives in PR 2.
- PKCE: `S256` only, required for non-confidential applications.
- Redirect URIs: `https`, or `http` on `localhost`, `127.0.0.1` or `[::1]`, in
  every environment.
- Metadata document fetch: HTTPS, port 443, public addresses only, connection
  pinned to the checked address, no redirects, 5-second timeout, 10,240 bytes.
- `Oauth::MetadataDocumentClient` uses `Net::HTTP`, with a comment that says
  why (pinned address and a streamed size limit), as an exception to the
  Faraday rule.
- UI: Seamrail. Read `DESIGN.md`. Use only its tokens and the component
  classes `btn`, `btn-solid`, `btn-outline`, `btn-danger`, `field`, `panel`,
  `label-mono`, `link`, `tag`.
- No metrics (drop WIT's Yabeda calls).
- Commit messages: Conventional Commits, one line, no attribution trailers.

## Review Focus

1. An existing confidential application that sends no `scope`, or
   `scope=read`, gets a token with exactly `read`. Pinned in Task 8.
2. An existing application that asks for `check` does not get it. Pinned in
   Task 8.
3. A `trusted` user cannot grant `cases` by hand-editing the form (posting
   `scopes[]=cases`). Pinned in Task 7 and Task 8.
4. A metadata document URL that resolves to a private address
   (`127.0.0.1`, `10.0.0.0/8`, `169.254.169.254`) is refused, and so is one
   that redirects. Pinned in Task 6.
5. A `client_credentials` token request from one IP, 31 times in a minute,
   is not throttled by the new rules. Pinned in Task 11.

---

### Task 1: Migration for public clients and PKCE

**Files:**
- Create: `db/migrate/<ts>_prepare_oauth_for_mcp_clients.rb`
- Modify: `db/schema.rb` (generated)
- Test: `test/models/oauth_application_test.rb`

**Interfaces:**
- Produces: `oauth_applications.dynamic` (boolean, default false, null false);
  `oauth_applications.secret` nullable; `oauth_access_grants.code_challenge`
  and `code_challenge_method` (string, null).

- [ ] **Step 1: Write the failing tests**

```ruby
test "a public application can have no secret" do
  app = Doorkeeper::Application.create!(name: "Pub", redirect_uri: "https://example.com/cb",
                                        confidential: false, dynamic: true)
  app.update_column(:secret, nil)
  assert_nil app.reload.secret
end

test "applications are not dynamic by default" do
  app = Doorkeeper::Application.create!(name: "Conf", redirect_uri: "https://example.com/cb")
  assert_not app.dynamic?
end
```

- [ ] **Step 2: Run, expect FAIL** (`unknown attribute 'dynamic'`).
  `bin/rails test test/models/oauth_application_test.rb`
- [ ] **Step 3: Write the migration.** `change_column_null :oauth_applications, :secret, true`
  in `up`; `down` raises `ActiveRecord::IrreversibleMigration` when
  `Doorkeeper::Application.where(secret: nil).exists?`, else restores the
  constraint. Add the three columns. Run `bin/rails db:migrate` and the test
  schema load.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: prepare oauth tables for public mcp clients`

### Task 2: Redirect URI rules

**Files:**
- Create: `app/services/oauth/redirect_uris.rb` (port, unchanged)
- Test: `test/services/oauth/redirect_uris_test.rb`

**Interfaces:**
- Produces: `Oauth::RedirectUris.loopback?(uri) -> Boolean`,
  `.error_for(uris) -> String | nil`, `.hosts(redirect_uri) -> Array<String>`,
  `MAX_LENGTH`.

- [ ] **Step 1: Port WIT's spec cases as Minitest**: https accepted; `http://localhost:3000/cb`,
  `http://127.0.0.1:8080/cb`, `http://[::1]/cb` accepted; `http://example.com/cb`
  refused with "must use https"; an empty list, a non-array and an over-long URI refused.
- [ ] **Step 2: Run, expect FAIL** (`uninitialized constant Oauth::RedirectUris`).
- [ ] **Step 3: Port the file.**
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: add redirect uri rules for mcp clients`

### Task 3: MCP scopes and the Doorkeeper config

**Files:**
- Create: `app/services/mcp_tools/scopes.rb`
- Modify: `config/initializers/doorkeeper.rb`
- Test: `test/services/mcp_tools/scopes_test.rb`, `test/integration/oauth_scopes_config_test.rb`

**Interfaces:**
- Consumes: `Oauth::RedirectUris.loopback?` (Task 2).
- Produces:
  - `McpTools::Scopes::Scope = Data.define(:name, :label, :description, :min_level, :phase)`
  - `McpTools::Scopes::ALL` (5 `Scope`s, order above), `NAMES` (`%w[check review cases protections iok]`),
    `BY_NAME`, `ALWAYS = "check"`, `STAFF_FLAG = :mcp_staff_tools`
  - `McpTools::Scopes.expand(string) -> Array<String>`: the MCP names in the
    string, in `ALL` order; other words dropped.
  - `McpTools::Scopes.consentable_for(user) -> Array<Scope>`: scopes with
    `user.at_least?(min_level)` and (phase 1, or `Flipper.enabled?(STAFF_FLAG, user)`).
  - `McpTools::Scopes.label(name) -> String`

- [ ] **Step 1: Write the failing tests**

```ruby
# scopes_test.rb
test "expand keeps only mcp names in order" do
  assert_equal %w[check cases], McpTools::Scopes.expand("read cases check bogus")
end

test "a user can consent to check only" do
  assert_equal %w[check], McpTools::Scopes.consentable_for(create_test_user).map(&:name)
end

test "an admin gets staff scopes only with the flag" do
  admin = create_test_user(access_level: :admin)
  assert_equal %w[check], McpTools::Scopes.consentable_for(admin).map(&:name)
  Flipper.enable(:mcp_staff_tools, admin)
  assert_equal McpTools::Scopes::NAMES, McpTools::Scopes.consentable_for(admin).map(&:name)
end

test "a trusted user with the flag gets check and review" do
  user = create_test_user(access_level: :trusted)
  Flipper.enable(:mcp_staff_tools, user)
  assert_equal %w[check review], McpTools::Scopes.consentable_for(user).map(&:name)
end

# oauth_scopes_config_test.rb
test "doorkeeper optional scopes hold every mcp scope" do
  assert_equal (%w[write admin] + McpTools::Scopes::NAMES).sort,
               Doorkeeper.config.optional_scopes.to_a.sort
end

test "default scope stays read" do
  assert_equal %w[read], Doorkeeper.config.default_scopes.to_a
end
```

  Check how `create_test_user` takes an access level in `test/test_helper.rb`
  and match it.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Write `scopes.rb`; change the Doorkeeper config:**
  `optional_scopes :write, :admin, :check, :review, :cases, :protections, :iok`
  (literals, with a comment that the test keeps them in step);
  `pkce_code_challenge_methods %w[S256]`; `force_pkce`;
  `force_ssl_in_redirect_uri { |uri| !Oauth::RedirectUris.loopback?(uri) }`
  (replaces `!Rails.env.development?`). Keep `base_controller` and
  `resource_owner_authenticator` from the base commit.
- [ ] **Step 4: Run the two files and `test/integration/api_authentication_test.rb`
  `test/integration/user_json_contract_test.rb`, expect PASS.**
- [ ] **Step 5: Commit** `feat: add the mcp oauth scopes and pkce to doorkeeper`

### Task 4: Discovery documents

**Files:**
- Create: `app/services/oauth/metadata.rb`, `app/controllers/oauth/metadata_controller.rb` (ports)
- Modify: `config/routes.rb`
- Test: `test/integration/oauth_discovery_test.rb`

**Interfaces:**
- Consumes: `McpTools::Scopes::NAMES`.
- Produces: `Oauth::Metadata.from_request(request)` with `#issuer`, `#resource`
  (`"#{issuer}/mcp"`), `#resource_metadata_url`, `#authorization_server`,
  `#protected_resource`. Routes `oauth_authorization_server_metadata`,
  `oauth_protected_resource_metadata`, `oauth_registration` (the last one is
  drawn in Task 5).

- [ ] **Step 1: Write the failing tests**

```ruby
test "authorization server metadata" do
  get "/.well-known/oauth-authorization-server"
  body = response.parsed_body
  assert_equal "http://www.example.com", body["issuer"]
  assert_equal McpTools::Scopes::NAMES, body["scopes_supported"]
  assert_equal %w[S256], body["code_challenge_methods_supported"]
  assert_equal %w[none], body["token_endpoint_auth_methods_supported"]
  assert_equal true, body["client_id_metadata_document_supported"]
  assert_equal "http://www.example.com/oauth/register", body["registration_endpoint"]
end

test "protected resource metadata, with and without the mcp suffix" do
  %w[/.well-known/oauth-protected-resource /.well-known/oauth-protected-resource/mcp].each do |path|
    get path
    assert_equal "http://www.example.com/mcp", response.parsed_body["resource"]
    assert_equal "phish.directory", response.parsed_body["resource_name"]
  end
end
```

- [ ] **Step 2: Run, expect FAIL** (404).
- [ ] **Step 3: Port.** `resource_name` is `"phish.directory"`.
  `service_documentation` and `resource_documentation` are
  `docs_page_url(page: "oauth")` until PR 3 adds the MCP docs page. Routes:
  the two `get "/.well-known/..."` lines from WIT's `config/routes/oauth.rb`,
  with `format: false`. The controller is `ActionController::API`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: serve oauth discovery documents for mcp clients`

### Task 5: Dynamic client registration

**Files:**
- Create: `app/services/oauth/client_registration.rb`, `app/services/oauth/invalid_client_metadata_error.rb`,
  `app/controllers/oauth/registrations_controller.rb` (ports)
- Modify: `config/routes.rb` (`post "/oauth/register", to: "oauth/registrations#create", as: :oauth_registration`)
- Test: `test/services/oauth/client_registration_test.rb`, `test/integration/oauth_registration_test.rb`

**Interfaces:**
- Produces: `Oauth::ClientRegistration.new(metadata).call -> Doorkeeper::Application`,
  `#attributes -> Hash` (`scopes: McpTools::Scopes::NAMES.join(" ")`,
  `confidential: false`, `dynamic: true`); `Oauth::InvalidClientMetadataError#code`.

- [ ] **Step 1: Port WIT's cases as Minitest.** Integration: a valid body gives
  `201` with `client_id`, `token_endpoint_auth_method: "none"` and
  `scope: "check review cases protections iok"`; the stored application is
  `dynamic`, not confidential, with a nil secret; a non-https redirect gives
  `400 invalid_redirect_uri`; `token_endpoint_auth_method: "client_secret_basic"`
  gives `400 invalid_client_metadata`; a body that is a JSON array gives `400`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Port.** Drop the Yabeda line. `ClientRegistration#call` sets
  `secret: nil` after create if Doorkeeper generated one (check with the test).
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: add dynamic client registration for mcp clients`

### Task 6: Client ID metadata documents

**Files:**
- Create: `app/services/oauth/metadata_document_client.rb`, `app/services/oauth/client_metadata_document.rb` (ports)
- Test: `test/services/oauth/metadata_document_client_test.rb`, `test/services/oauth/client_metadata_document_test.rb`

**Interfaces:**
- Consumes: `Oauth::ClientRegistration#attributes`, `Oauth::RedirectUris::MAX_LENGTH`.
- Produces: `Oauth::ClientMetadataDocument.client_id?(client_id) -> Boolean`,
  `.new(client_id, client: MetadataDocumentClient.new).application -> Doorkeeper::Application`
  (raises `InvalidClientMetadataError`); `Oauth::MetadataDocumentClient#fetch(uri) -> Hash`
  (raises `FetchError`), `.blocked?(address) -> Boolean`.

- [ ] **Step 1: Port WIT's cases.** `MetadataDocumentClient`: `blocked?` true for
  `127.0.0.1`, `10.1.2.3`, `169.254.169.254`, `::1`, `fc00::1`; a redirect
  response raises `FetchError`; a body over 10,240 bytes raises `FetchError`;
  port 8443 refused. Stub DNS and `Net::HTTP` as WIT's spec does; no real
  network. `ClientMetadataDocument`: a document whose `client_id` differs is
  refused; a fresh copy is reused without a fetch; the stored application is
  `dynamic` with the URL as `uid`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Port both files, with the Net::HTTP comment.**
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: accept client id metadata documents`

### Task 7: Consent scope rules

**Files:**
- Create: `app/services/oauth/consent_scopes.rb` (new logic; WIT's is a starting point only)
- Test: `test/services/oauth/consent_scopes_test.rb`

**Interfaces:**
- Consumes: `McpTools::Scopes` (Task 3).
- Produces: `Oauth::ConsentScopes.new(user:, requested:, previous:)`:
  - `#requested_scope -> String`: `check` plus the requested MCP scopes that
    `consentable_for(user)` allows, in `ALL` order. A blank `requested` means
    all of `NAMES`.
  - `#items -> Array<Item(scope, checked)>`: one per scope in
    `requested_scope` except `check`; `checked` is true only when the scope is
    in `previous`.
  - `#granted_scope(checked_names) -> String`: `check` plus each name in
    `checked_names` that is in `requested_scope`.

- [ ] **Step 1: Write the failing tests**

```ruby
test "blank request means every scope the person may grant" do
  admin = staff(:admin)
  assert_equal "check review cases protections iok",
               Oauth::ConsentScopes.new(user: admin, requested: nil, previous: nil).requested_scope
end

test "a trusted user cannot grant admin scopes, even when posted" do
  consent = Oauth::ConsentScopes.new(user: staff(:trusted), requested: "check review cases", previous: nil)
  assert_equal "check review", consent.requested_scope
  assert_equal "check review", consent.granted_scope(%w[review cases])
end

test "scopes start unchecked unless granted before" do
  consent = Oauth::ConsentScopes.new(user: staff(:admin), requested: nil, previous: "check cases")
  assert_equal({ "review" => false, "cases" => true, "protections" => false, "iok" => false },
               consent.items.to_h { |i| [ i.scope.name, i.checked ] })
end

test "staff scopes drop when the flag is off" do
  admin = create_test_user(access_level: :admin)
  assert_equal "check", Oauth::ConsentScopes.new(user: admin, requested: nil, previous: nil).requested_scope
end
```

  `staff(level)` is a local helper: a user at that level with
  `mcp_staff_tools` on for them.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: add consent scope rules for mcp clients`

### Task 8: The consent page

**Files:**
- Create: `app/controllers/oauth/authorizations_controller.rb`,
  `app/views/oauth/authorizations/{new,error,unavailable}.html.erb`, `_scope.html.erb`
- Modify: `config/routes.rb` (`use_doorkeeper`: `controllers authorizations: "oauth/authorizations"`)
- Modify: `test/integration/oauth_authorize_test.rb` (from the base commit)
- Test: `test/integration/oauth_mcp_flow_test.rb`

**Interfaces:**
- Consumes: Tasks 4 to 7.
- Produces: the MCP consent flow at `/oauth/authorize`.

`Oauth::AuthorizationsController < Doorkeeper::AuthorizationsController`:
- `layout "application"`; the CSP `form_action` of WIT.
- `before_action`s, in this order:
  1. `load_client_metadata_document` (all actions): as WIT.
  2. `check_resource` (`new`, `create`): a `resource` other than
     `Oauth::Metadata#resource` renders `unavailable`, `400`.
  3. `normalize_scope` (`new`, `create`, `destroy`): for a `dynamic`
     application, `params[:scope] = consent_scopes.requested_scope`. For any
     other application, remove MCP names from `params[:scope]` (a scope left
     blank stays blank, so Doorkeeper uses `read`).
  4. `drop_unapproved_scopes` (`create`): for a `dynamic` application,
     `params[:scope] = consent_scopes.granted_scope(params[:scopes])`.
- `consent_scopes` builds `Oauth::ConsentScopes.new(user: current_user, requested: params[:scope], previous: <the person's last unrevoked token scopes for this app>)`.
- Do not port `sync_client_scopes`.
- `new.html.erb`: for a `dynamic` application, the client name, the redirect
  host (`Oauth::RedirectUris.hosts`), "Checks links, emails, phone numbers and
  domains" for `check` with no box, one `field` checkbox (`scopes[]`) per
  `consent_scopes.items`, **Allow** (`btn btn-solid`), **Deny**
  (`btn btn-outline`). For any other application, the same page with
  Doorkeeper's scope list and no checkboxes.

- [ ] **Step 1: Write the failing tests** in `oauth_mcp_flow_test.rb`. Use a
  PKCE pair (`verifier = SecureRandom.urlsafe_base64(48)`,
  `challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false)`).
  - `dynamic app, no scope: an admin with the flag sees four boxes, all unchecked`
  - `dynamic app: a user sees no boxes and the token holds exactly check`
  - `dynamic app: the token holds check plus the checked scopes` (check `cases`
    only → `"check cases"`)
  - `dynamic app: a trusted user posting scopes[]=cases gets check review at most`
  - `dynamic app without code_challenge is refused`
  - `a resource other than /mcp is refused with 400`
  - `a loopback redirect works in the test environment`
  - `a second consent starts with the earlier scopes checked`
  - `refresh gives a new refresh token and the old one stops working`
  - `confidential app, no scope: token has exactly read` (regression)
  - `confidential app, scope=read: token has exactly read` (regression)
  - `confidential app, scope=check: token does not have check`
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement the controller, the route change and the views.**
- [ ] **Step 4: Run this file, `oauth_authorize_test.rb`, `api_authentication_test.rb`,
  `user_json_contract_test.rb`, `identity_api_test.rb`, `saml_idp_test.rb`. Expect PASS.**
- [ ] **Step 5: Commit** `feat: add the mcp consent page`

### Task 9: Connected apps page

**Files:**
- Create: `app/views/doorkeeper/authorized_applications/index.html.erb`
- Modify: `config/routes.rb` (`skip_controllers :applications, :token_info`),
  `config/initializers/doorkeeper.rb` (`Rails.application.config.to_prepare { Doorkeeper::AuthorizedApplicationsController.layout "dashboard" }`),
  `app/helpers/navigation_helper.rb` ("Connected apps" in "Developer", after "API keys")
- Test: `test/integration/connected_apps_test.rb`, `test/helpers/navigation_helper_test.rb` (Modify)

- [ ] **Step 1: Write the failing tests**: a signed-in person with a token for
  "Claude" sees "Claude" and the scope labels on `/oauth/authorized_applications`;
  **Revoke** revokes every token of that app for that person and none of
  another person's; a signed-out person is sent to `login_path`; the nav has
  "Connected apps" for a `user`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Labels come from `McpTools::Scopes.label`; a
  non-MCP scope shows its name.
- [ ] **Step 4: Run, expect PASS**, plus `navigation_coverage_test.rb`.
- [ ] **Step 5: Commit** `feat: add a connected apps page`

### Task 10: Unused client cleanup

**Files:**
- Create: `app/jobs/oauth_unused_clients_cleanup_job.rb` (port of WIT `Cleanup::UnusedOauthClientsJob`)
- Modify: `config/recurring.yml` (daily at 04:30, as the other cleanup entries are written)
- Test: `test/jobs/oauth_unused_clients_cleanup_job_test.rb`

- [ ] **Step 1: Port WIT's cases**: deletes a `dynamic` app older than a day
  with no unrevoked token; keeps one with a token, one younger than a day,
  and a non-dynamic app.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Port.** `queue_as :maintenance`. Keep `destroy_all`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: delete unused mcp oauth clients daily`

### Task 11: CORS and rate limits

**Files:**
- Modify: `config/initializers/cors.rb`, `config/initializers/rack_attack.rb`
- Test: `test/integration/rate_limiting_test.rb` (Modify), `test/integration/oauth_cors_test.rb` (Create)

**Interfaces:**
- Produces: `Rack::Attack::MCP_OAUTH_PATHS`, `Rack::Attack.mcp_unauthenticated?(req)`,
  `Rack::Attack.mcp_platform?(req)`, `MCP_PLATFORM_RANGE = IPAddr.new("160.79.104.0/21")`.

- [ ] **Step 1: Write the failing tests**
  - CORS: an `OPTIONS` preflight from `https://claude.ai` to `/oauth/token`,
    `/oauth/register`, `/oauth/revoke` and `/.well-known/oauth-authorization-server`
    gets `Access-Control-Allow-Origin: *`, and the response exposes
    `WWW-Authenticate` and `Mcp-Protocol-Version`.
  - `mcp/unauthenticated/ip`: the 31st `GET /.well-known/oauth-authorization-server`
    in a minute from one IP gets `429`.
  - `oauth_register/ip`: the 11th `POST /oauth/register` in a minute gets `429`.
  - `mcp/platform`: 100 requests from `160.79.105.1` get no `429`, and do not
    count toward `req/ip`.
  - `client_credentials`: 31 `POST /oauth/token` with
    `grant_type=client_credentials` from one IP get no `429`.
  - `THROTTLED_POST_PATHS` is unchanged.
  Follow the file's existing setup for the cache store and the clock.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** CORS: a new `allow` block, `origins "*"`, for
  `/mcp`, `/.well-known/*`, `/oauth/token`, `/oauth/register`,
  `/oauth/revoke`, `credentials: false`. Rack::Attack: as spec item 12.
  `MCP_OAUTH_PATHS` are `/oauth/register`, `/oauth/authorize`, `/oauth/token`,
  `/oauth/revoke`; any `/.well-known/` path also matches; `/mcp` matches only
  without an `Authorization` header; a token request with
  `grant_type=client_credentials` never matches.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: add cors and rate limits for mcp oauth`

### Task 12: OAuth docs page

**Files:**
- Modify: `app/views/docs/oauth.html.erb` (lines 68-90 say other scopes are refused)
- Test: `test/integration/docs_pages_test.rb` (Modify)

- [ ] **Step 1: Write the failing test**: `/docs/oauth` lists `check`,
  `review`, `cases`, `protections`, `iok`, and says they are for MCP clients only.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Edit the page.** A short table: scope, what it allows,
  minimum level. Say that a client that registers itself gets only these.
  STE writing rules; no em dashes.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `docs: list the mcp oauth scopes`

### Task 13: Whole-branch check

- [ ] **Step 1:** `bin/rails test`. Expect 0 failures, 0 errors.
- [ ] **Step 2:** `bin/rubocop --cache-root $TMPDIR/rcache`. Expect no offenses.
- [ ] **Step 3:** `bundle exec brakeman --quiet --no-pager`. Expect no warnings.
- [ ] **Step 4:** By hand in `bin/dev`: register with
  `curl -X POST localhost:3000/oauth/register -H 'Content-Type: application/json' -d '{"client_name":"Test","redirect_uris":["http://localhost:8765/cb"]}'`,
  open `/oauth/authorize` with a PKCE challenge, sign in, see the page,
  approve, trade the code at `/oauth/token`. Record what you saw.
- [ ] **Step 5:** Run the `adversarial-review` skill on the branch before a PR.
