# frozen_string_literal: true

require "admin_constraint"

Rails.application.routes.draw do
  # ===========================================
  # Health Checks
  # ===========================================
  get "up" => "rails/health#show", as: :rails_health_check

  # OkComputer health checks mounted at /health
  mount OkComputer::Engine, at: "/health"

  # ===========================================
  # OAuth 2.0 (Doorkeeper)
  # ===========================================
  use_doorkeeper do
    # The consent page with the MCP scope rules (Oauth::AuthorizationsController).
    controllers authorizations: "oauth/authorizations"
    # authorized_applications is the Connected apps page.
    skip_controllers :applications, :token_info
  end

  # OpenID Connect UserInfo endpoint
  get "/oauth/userinfo", to: "oauth/userinfo#show"

  # RFC 7591 dynamic client registration, for MCP clients.
  post "/oauth/register", to: "oauth/registrations#create", as: :oauth_registration, format: false

  # RFC 8414 and RFC 9728 discovery, for MCP clients. A client may add the MCP
  # path after the protected resource path, so the suffix is optional.
  get "/.well-known/oauth-authorization-server", to: "oauth/metadata#authorization_server",
                                                 as: :oauth_authorization_server_metadata, format: false
  get "/.well-known/oauth-protected-resource(/:resource_path)", to: "oauth/metadata#protected_resource",
                                                               as: :oauth_protected_resource_metadata, format: false,
                                                               constraints: { resource_path: "mcp" }

  # The MCP server (McpController). No format suffix: the per-token rate
  # limits in config/initializers/rack_attack.rb match the path /mcp.
  post "/mcp", to: "mcp#create", as: :mcp, format: false
  match "/mcp", to: "mcp#method_not_allowed", via: [ :get, :delete ], format: false

  # ===========================================
  # Development Tools (unauthenticated)
  # ===========================================
  if Rails.env.development?
    mount LetterOpenerWeb::Engine, at: "/letter_opener"
  end

  # ===========================================
  # Admin Engines (protected by AdminConstraint)
  # ===========================================
  # These five reach further than the admin CRUD screens do. Blazer runs
  # arbitrary SQL against the primary database, which walks around every
  # application-level check: an admin could read credentials straight out of
  # the tables, and creating service keys is supposed to be superadmin-only.
  # Flipper toggles security-relevant flags, Mission Control can manipulate
  # queued work, and PgHero and the console audits expose production internals.
  constraints AdminConstraint.new(minimum_level: :superadmin) do
    # Feature flags UI
    mount Flipper::UI.app(Flipper) => "/admin/flipper"

    # Background jobs dashboard
    mount MissionControl::Jobs::Engine => "/admin/jobs"

    # BI dashboards
    mount Blazer::Engine => "/admin/blazer"

    # Console audit UI
    mount Audits1984::Engine => "/admin/console_audits"

    # PostgreSQL monitoring
    mount PgHero::Engine => "/admin/pghero"
  end

  # ===========================================
  # Authentication Routes
  # ===========================================
  scope :auth do
    get "login", to: "auth#login", as: :login
    post "login", to: "auth#send_magic_link"
    post "password_login", to: "auth#password_login", as: :password_login
    get "magic_link/:token", to: "auth#magic_link_login", as: :magic_link_login
    delete "logout", to: "auth#logout", as: :logout
    get "me", to: "auth#me", as: :auth_me

    # Password reset
    get "password/forgot", to: "auth/passwords#new", as: :forgot_password
    post "password/forgot", to: "auth/passwords#create"
    get "password/reset/:token", to: "auth/passwords#edit", as: :reset_password
    patch "password/reset/:token", to: "auth/passwords#update"

    # Email confirmation
    get "confirm/:token", to: "auth/confirmations#show", as: :confirm_email
    post "confirm/resend", to: "auth/confirmations#create", as: :resend_confirmation
  end

  # ===========================================
  # Public XARF Utility
  # ===========================================
  # Generating a report is open to anyone. Sending it is not: submit requires
  # a signed-in user, because it puts mail in someone else's inbox.
  get  "xarf",          to: "xarf#new",      as: :xarf
  post "xarf",          to: "xarf#create"
  get  "xarf/download", to: "xarf#download", as: :xarf_download
  post "xarf/submit",   to: "xarf#submit",   as: :xarf_submit

  # ===========================================
  # Public Case Evidence
  # ===========================================
  # No sign-in: the token in the path is the only credential. Registrars,
  # hosts and vendors get this link with our reports.
  get "case/:token", to: "public_cases#show", as: :public_case

  # ===========================================
  # Documentation
  # ===========================================
  # Mount rswag BEFORE the catch-all docs/:page route
  mount Rswag::Ui::Engine => "/docs/api"
  mount Rswag::Api::Engine => "/api-docs"
  get "docs", to: "docs#index", as: :docs
  get "docs/:page", to: "docs#show", as: :docs_page

  # ===========================================
  # User Routes
  # ===========================================
  get "signup", to: "users#new", as: :signup
  post "signup", to: "users#create"

  # Public avatar URLs
  scope "/u/:pd_id", constraints: { pd_id: /PDU\d[a-zA-Z0-9]{7}/ } do
    get "avatar", to: "users/avatars#show", as: :user_avatar
    get "avatar/:variant", to: "users/avatars#show"
    get "initials", to: "users/avatars#initials", as: :user_initials
    get "initials/:variant", to: "users/avatars#initials"
  end

  # ===========================================
  # Dashboard Routes
  # ===========================================
  namespace :dashboard do
    root to: "dashboard#index"

    # Lookups. One controller handles every type; the paths and helper names
    # are unchanged so existing links keep working.
    get  "check",       to: "checks#new",    as: :domain_check, defaults: { type: "domain" }
    post "check",       to: "checks#create",                    defaults: { type: "domain" }

    get  "check_url",   to: "checks#new",    as: :url_check,    defaults: { type: "url" }
    post "check_url",   to: "checks#create",                    defaults: { type: "url" }

    get  "check_phone", to: "checks#new",    as: :phone_check,  defaults: { type: "phone" }
    post "check_phone", to: "checks#create",                    defaults: { type: "phone" }

    get  "check_email", to: "checks#new",    as: :email_check,  defaults: { type: "email" }
    post "check_email", to: "checks#create",                    defaults: { type: "email" }

    resources :api_keys, only: [ :index, :create, :destroy ] do
      member do
        post :regenerate
      end
    end

    resource :profile, only: [ :show, :edit, :update ]
    resources :sessions, only: [ :index, :destroy ]

    # Scam classification (trusted+ users only)
    get "classifications", to: "classifications#index", as: :classifications
    get "classifications/:type/:id", to: "classifications#show", as: :classification
    post "classifications/:type/:id", to: "classifications#create", as: :create_classification
    post "classifications/:type/:id/mark_clean", to: "classifications#mark_clean", as: :mark_clean_classification
    post "classifications/:type/:id/skip", to: "classifications#skip", as: :skip_classification
  end

  # ===========================================
  # Admin Routes
  # ===========================================
  namespace :admin do
    root to: "dashboard#index"

    get "quick_search", to: "quick_search#index"

    resources :users do
      member do
        post :impersonate
        post :suspend
        post :reactivate
        post :lock
        post :unlock
        post :make_admin
        post :remove_privileges
        post :add_service_role
        delete "service_roles/:role_id", action: :remove_service_role, as: :remove_service_role
      end
      collection do
        get :search
      end
    end

    resources :services do
      member do
        post :suspend
        post :reactivate
        post :decommission
      end
      resources :keys, controller: "service_keys", only: [ :index, :create, :destroy ] do
        member do
          post :deprecate
          post :revoke
          post :trust
          post :untrust
        end
      end
      resources :webhooks, controller: "service_webhooks", only: [ :index, :create, :destroy ]
    end

    resources :domains, controller: "phish_domains", only: [ :index, :show ]
    resources :urls, controller: "phish_urls", only: [ :index, :show ]
    resources :phone_numbers, controller: "phish_phone_numbers", only: [ :index, :show ]
    resources :emails, controller: "phish_emails", only: [ :index, :show ]
    resources :verdicts, only: [ :index, :show, :edit, :update ]
    resources :protections, only: [ :index, :show, :new, :create, :destroy ]

    # IOK detection rules, synced from phish-report/IOK
    resources :iok_indicators, only: [ :index, :show ] do
      member do
        post :enable
        post :disable
        post :severity
      end
      collection do
        post :sync
      end
    end

    # Monitoring
    resources :api_requests, only: [ :index, :show ]
    # Reports from MCP agents (pd_feedback), resolved a group at a time
    resources :mcp_feedbacks, only: [ :index, :show ] do
      collection do
        post :resolve
      end
    end
    resources :webhook_deliveries, only: [ :index, :show ] do
      member do
        post :retry
      end
    end

    # Report/Abuse system
    namespace :report do
      resources :abuse_contacts do
        collection do
          get :import
          post :import, action: :perform_import
        end
      end
      resources :cases, only: [ :index, :show ] do
        member do
          post :retry_submission
          post :escalate
          post :resolve
          post :rotate_public_link
        end

        resources :disputes, only: [], controller: "case_disputes" do
          member do
            post :uphold
            post :overturn
            post :dismiss
          end
        end
      end
    end

    # SAML Service Providers
    namespace :saml do
      resources :service_providers do
        member do
          post :enable
          post :disable
        end
      end
      resources :authentications, only: [ :index, :show ]
    end

    # Stop impersonation
    delete "stop_impersonating", to: "impersonation#destroy", as: :stop_impersonating
  end

  # ===========================================
  # API Routes (v1)
  # ===========================================
  namespace :api do
    namespace :v1 do
      # Health check
      get "health", to: "health#show"

      # Authentication
      namespace :auth do
        post "authenticate", to: "auth#authenticate"  # Service-to-service auth
        post "token", to: "auth#token"                # Get access token
        post "refresh", to: "auth#refresh"            # Refresh token
      end

      # Current user
      namespace :user do
        get "me", to: "users#me"
        put "me", to: "users#update"
      end

      # Domain checking
      namespace :domain do
        get "check", to: "domains#check"
        post "check", to: "domains#check"
        get "bulk", to: "domains#bulk"
        post "bulk", to: "domains#bulk"

        # WHOIS/RDAP registration info
        get "whois", to: "whois#check"
        post "whois", to: "whois#check"
        get "whois/bulk", to: "whois#bulk"
        post "whois/bulk", to: "whois#bulk"

        resources :protections, only: [ :index, :show, :create, :destroy ]
      end

      # URL checking
      namespace :url do
        get "check", to: "urls#check"
        post "check", to: "urls#check"
        get "bulk", to: "urls#bulk"
        post "bulk", to: "urls#bulk"
      end

      # Phone number checking
      namespace :phone do
        get "check", to: "phone_numbers#check"
        post "check", to: "phone_numbers#check"
        get "bulk", to: "phone_numbers#bulk"
        post "bulk", to: "phone_numbers#bulk"
      end

      # Email checking
      namespace :email do
        get "check", to: "emails#check"
        post "check", to: "emails#check"
        get "bulk", to: "emails#bulk"
        post "bulk", to: "emails#bulk"
      end

      # Trusted source ingestion. Needs a service key marked trusted_source:
      # these endpoints write verdicts rather than return them.
      namespace :source do
        post "domains", to: "entries#domains"
        post "urls", to: "entries#urls"
        post "emails", to: "entries#emails"
        post "phone_numbers", to: "entries#phone_numbers"
      end

      # Webhooks
      resources :webhooks, only: [ :index, :create, :destroy ]

      # Admin API endpoints
      namespace :admin do
        post "domain/bulk_import", to: "domains#bulk_import"
      end

      # Identity API (service-to-service user management)
      namespace :identity do
        resources :users, only: [ :show, :create, :update ] do
          collection do
            get :by_email
          end
        end
        post "authenticate", to: "auth#authenticate"
      end
    end
  end

  # ===========================================
  # SAML Identity Provider
  # ===========================================
  namespace :saml do
    get  "metadata", to: "idp#metadata"
    get  "auth",     to: "idp#new"
    post "auth",     to: "idp#create"
    post "logout",   to: "idp#logout"
  end

  # ===========================================
  # Root Route
  # ===========================================
  root to: "home#index"

  # ===========================================
  # Catch-all for 404s (must be last)
  # ===========================================
  # match "*path", to: "errors#not_found", via: :all
end
