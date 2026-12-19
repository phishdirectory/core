# frozen_string_literal: true

# The one definition of what the app links to. The dashboard sidebar, the admin
# sidebar and the Cmd-K palette all render from these sections, so a page added
# here shows up in all three.
#
# A section is { title:, items:, ... }; an item is { label:, path:, icon:,
# keywords:, controller:, match:, description: }. `controller` and `match` (request params) decide when the
# item is highlighted. Items without a controller are links out of the app
# (mounted engines) and are never highlighted.
module NavigationHelper
  CHECK_CIRCLE = "M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"

  # Heroicons outline paths, for the sidebars, the palette and shared/empty_state.
  ICONS = {
    home: "M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6",
    users: "M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z",
    services: "M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01",
    domains: "M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9",
    urls: "M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1",
    phone: "M3 5a2 2 0 012-2h3.28a1 1 0 01.948.684l1.498 4.493a1 1 0 01-.502 1.21l-2.257 1.13a11.042 11.042 0 005.516 5.516l1.13-2.257a1 1 0 011.21-.502l4.493 1.498a1 1 0 01.684.949V19a2 2 0 01-2 2h-1C9.716 21 3 14.284 3 6V5z",
    email: "M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z",
    verdicts: CHECK_CIRCLE,
    check: CHECK_CIRCLE,
    inbox: "M20 13V6a2 2 0 00-2-2H6a2 2 0 00-2 2v7m16 0v5a2 2 0 01-2 2H6a2 2 0 01-2-2v-5m16 0h-2.586a1 1 0 00-.707.293l-2.414 2.414a1 1 0 01-.707.293h-3.172a1 1 0 01-.707-.293l-2.414-2.414A1 1 0 006.586 13H4",
    protected: "M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z",
    iok: "M9.75 3.104v5.714a2.25 2.25 0 01-.659 1.591L5 14.5M9.75 3.104c-.251.023-.501.05-.75.082m.75-.082a24.301 24.301 0 014.5 0m0 0v5.714c0 .597.237 1.17.659 1.591L19.8 15.3M14.25 3.104c.251.023.501.05.75.082M19.8 15.3l-1.57.393A9.065 9.065 0 0112 15a9.065 9.065 0 00-6.23-.693L5 14.5m14.8.8l1.402 1.402c1.232 1.232.65 3.318-1.067 3.611A48.309 48.309 0 0112 21c-2.773 0-5.491-.235-8.135-.687-1.718-.293-2.3-2.379-1.067-3.61L5 14.5",
    api_requests: "M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z",
    webhooks: "M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9",
    abuse_contacts: "M3 8l7.89 5.26a2 2 0 002.22 0L21 8M5 19h14a2 2 0 002-2V7a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z",
    report_cases: "M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z",
    flags: "M12 6V4m0 2a2 2 0 100 4m0-4a2 2 0 110 4m-6 8a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4m6 6v10m6-2a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4",
    jobs: "M13 10V3L4 14h7v7l9-11h-7z",
    analytics: "M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z",
    audits: "M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z",
    database: "M4 7v10c0 2.21 3.582 4 8 4s8-1.79 8-4V7M4 7c0 2.21 3.582 4 8 4s8-1.79 8-4M4 7c0-2.21 3.582-4 8-4s8 1.79 8 4m0 5c0 2.21-3.582 4-8 4s-8-1.79-8-4",
    search: "M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z",
    link: "M13.828 10.172a4 4 0 010 5.656l-3 3a4 4 0 01-5.656-5.656l1.5-1.5M10.172 13.828a4 4 0 010-5.656l3-3a4 4 0 015.656 5.656l-1.5 1.5",
    clipboard: "M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-6 9l2 2 4-4",
    key: "M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z",
    book: "M12 6.253v13m0-13C10.832 5.477 9.246 5 7.5 5S4.168 5.477 3 6.253v13C4.168 18.477 5.754 18 7.5 18s3.332.477 4.5 1.253m0-13C13.168 5.477 14.754 5 16.5 5c1.747 0 3.332.477 4.5 1.253v13C19.832 18.477 18.247 18 16.5 18c-1.746 0-3.332.477-4.5 1.253",
    profile: "M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z",
    sessions: "M9.75 17L9 20l-1 1h8l-1-1-.75-3M3 13h18M5 17h14a2 2 0 002-2V5a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z",
    report: "M3 21v-4m0 0V5a2 2 0 012-2h6.5l1 1H21l-3 6 3 6h-8.5l-1-1H5a2 2 0 00-2 2zm9-13.5V9",
    gear: "M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z M15 12a3 3 0 11-6 0 3 3 0 016 0z"
  }.freeze

  def user_navigation
    sections = [
      { title: "Overview", items: [
        nav_item("Dashboard", dashboard_root_path, :home, "home main", controller: "dashboard/dashboard"),
        # All four lookups share one controller, so the type tells them apart.
        nav_item("Check domain", dashboard_domain_check_path, :search, "scan phishing verify check domain",
                 controller: "dashboard/checks", match: { type: "domain" }),
        nav_item("Check URL", dashboard_url_check_path, :link, "scan phishing verify check url link",
                 controller: "dashboard/checks", match: { type: "url" }),
        nav_item("Check phone", dashboard_phone_check_path, :phone, "scan scam verify check phone number",
                 controller: "dashboard/checks", match: { type: "phone" }),
        nav_item("Check email", dashboard_email_check_path, :email, "scan fraud verify check email address",
                 controller: "dashboard/checks", match: { type: "email" }),
        nav_item("Report abuse", xarf_path, :report, "xarf abuse report takedown registrar hosting",
                 controller: "xarf")
      ] }
    ]

    if current_user&.trusted?
      sections << { title: "Trusted user", role: :trusted, items: [
        nav_item("Classifications", dashboard_classifications_path, :clipboard, "classify scam category vote",
                 controller: "dashboard/classifications")
      ] }
    end

    sections << { title: "Developer", items: [
      nav_item("API keys", dashboard_api_keys_path, :key, "keys tokens auth", controller: "dashboard/api_keys"),
      nav_item("Connected apps", oauth_authorized_applications_path, :link, "oauth mcp claude apps revoke",
               controller: "doorkeeper/authorized_applications"),
      nav_item("Documentation", docs_path, :book, "api reference help")
    ] }
    sections << { title: "Account", items: [
      nav_item("Profile", dashboard_profile_path, :profile, "account settings user", controller: "dashboard/profiles"),
      nav_item("Sessions", dashboard_sessions_path, :sessions, "devices login", controller: "dashboard/sessions")
    ] }

    if current_user&.admin?
      sections << { title: "Admin", items: [ nav_item("Admin panel", admin_root_path, :gear, "admin panel") ] }
    end

    sections
  end

  def admin_navigation
    [
      { title: "Overview", items: [
        nav_item("Admin home", admin_root_path, :home, "admin panel", controller: "admin/dashboard")
      ] },
      { title: "Management", key: "management", items: [
        nav_item("Users", admin_users_path, :users, "users accounts", controller: "admin/users"),
        nav_item("Services", admin_services_path, :services, "services api clients", controller: "admin/services"),
        nav_item("SAML providers", admin_saml_service_providers_path, :key, "saml sso identity service providers",
                 controller: "admin/saml/service_providers")
      ] },
      { title: "Phishing data", key: "phishing", collapsed: true, items: [
        nav_item("Domains", admin_domains_path, :domains, "domains phishing", controller: "admin/phish_domains"),
        nav_item("URLs", admin_urls_path, :urls, "urls phishing links", controller: "admin/phish_urls"),
        nav_item("Phone numbers", admin_phone_numbers_path, :phone, "phone numbers scam",
                 controller: "admin/phish_phone_numbers"),
        nav_item("Emails", admin_emails_path, :email, "emails fraud", controller: "admin/phish_emails"),
        nav_item("Verdicts", admin_verdicts_path, :verdicts, "verdicts classifications confidence",
                 controller: "admin/verdicts"),
        nav_item("Protected", admin_protections_path, :protected, "protected whitelist safe",
                 controller: "admin/protections"),
        nav_item("IOK indicators", admin_iok_indicators_path, :iok, "iok rules phishing kits fingerprints",
                 controller: "admin/iok_indicators")
      ] },
      { title: "Monitoring", key: "monitoring", items: [
        nav_item("API requests", admin_api_requests_path, :api_requests, "api requests logs debug",
                 controller: "admin/api_requests"),
        nav_item("MCP feedback", admin_mcp_feedbacks_path, :inbox, "mcp feedback agent reports tools claude",
                 controller: "admin/mcp_feedbacks"),
        nav_item("Webhook deliveries", admin_webhook_deliveries_path, :webhooks, "webhooks deliveries retry",
                 controller: "admin/webhook_deliveries"),
        nav_item("SAML sign-ins", admin_saml_authentications_path, :sessions, "saml sso authentications sign-ins logins",
                 controller: "admin/saml/authentications")
      ] },
      { title: "Reporting", key: "reporting", items: [
        nav_item("Abuse contacts", admin_report_abuse_contacts_path, :abuse_contacts,
                 "abuse contacts registrar hosting report", controller: "admin/report/abuse_contacts"),
        nav_item("Report cases", admin_report_cases_path, :report_cases, "cases reports submissions takedown",
                 controller: "admin/report/cases")
      ] },
      { title: "Tools", key: "tools", collapsed: true, items: [
        nav_item("Feature flags", "/admin/flipper", :flags, "flags features toggle",
                 description: "Manage Flipper feature toggles"),
        nav_item("Background jobs", "/admin/jobs", :jobs, "jobs queue workers",
                 description: "Monitor Solid Queue jobs"),
        nav_item("Analytics", "/admin/blazer", :analytics, "analytics sql queries blazer",
                 description: "Run SQL queries and view dashboards"),
        nav_item("Console audits", "/admin/console_audits", :audits, "console logs audit",
                 description: "Review Rails console activity"),
        nav_item("Database monitor", "/admin/pghero", :database, "database postgres pghero")
      ] }
    ]
  end

  def nav_active?(item)
    controller_path == item[:controller] &&
      item.fetch(:match, {}).all? { |name, value| params[name] == value }
  end

  # Everything the palette can jump to for the signed-in user. Admin and
  # trusted entries carry a role, and the tone the palette marks it with.
  def command_palette_items
    groups = user_navigation.map { |section| [ section[:title], section[:role], section ] }
    if current_user&.admin?
      groups += admin_navigation.map { |section| [ "Admin: #{section[:title]}", :admin, section ] }
    end

    groups.flat_map do |name, role, section|
      section[:items].map do |item|
        { name: item[:label], section: name, url: item[:path], keywords: item[:keywords],
          role: role, role_tone: role && access_level_tone(role) }.compact
      end
    end.uniq { |item| item[:url] }
  end

  private

  def nav_item(label, path, icon, keywords, controller: nil, match: {}, description: nil)
    { label: label, path: path, icon: ICONS.fetch(icon), keywords: keywords, controller: controller, match: match,
      description: description }
  end
end
