# frozen_string_literal: true

module Admin
  # JSON results for the Cmd-K palette.
  #
  # A query that starts with a model's public id prefix (usr_, dom_, ...) is a
  # lookup of that one record. Anything else is a substring search over every
  # searchable type.
  class QuickSearchController < BaseController
    RESULT_LIMIT = 10
    PER_TYPE_LIMIT = 5

    SearchType = Struct.new(:model, :section, :columns, :includes, keyword_init: true)

    TYPES = [
      SearchType.new(model: User, section: "Users", columns: %w[email username first_name last_name pd_id], includes: []),
      SearchType.new(model: Service, section: "Services", columns: %w[name], includes: [ :service_keys ]),
      SearchType.new(model: Phish::Domain, section: "Domains", columns: %w[domain], includes: [ :verdict ]),
      SearchType.new(model: Phish::Url, section: "URLs", columns: %w[url], includes: [ :verdict ]),
      SearchType.new(model: Phish::PhoneNumber, section: "Phone Numbers", columns: %w[phone_number], includes: [ :verdict ]),
      SearchType.new(model: Phish::Email, section: "Emails", columns: %w[email], includes: [ :verdict ])
    ].freeze

    TYPES_BY_PREFIX = TYPES.index_by { |type| type.model.public_id_prefix }.freeze

    def index
      query = params[:q].to_s.strip
      return render json: { results: [] } if query.blank?

      results = search(query).first(RESULT_LIMIT)
      render json: { results: results.map { |type, record| result_for(type, record) } }
    end

    private

    def search(query)
      type = TYPES_BY_PREFIX[query[/\A([a-z]+)_/i, 1]&.downcase]
      return lookup(type, query) if type
      return lookup(TYPES_BY_PREFIX.fetch("usr"), query) if query.match?(/\Apdu/i)

      TYPES.flat_map do |each_type|
        find_matching(each_type, query).map { |record| [ each_type, record ] }
      end
    end

    def lookup(type, query)
      record = scope_for(type).find_by_public_id(query)
      record ||= User.find_by(pd_id: query.upcase) if type.model == User
      record ? [ [ type, record ] ] : []
    end

    def find_matching(type, query)
      conditions = type.columns.map { |column| "#{column} ILIKE :q" }.join(" OR ")
      scope_for(type).where(conditions, q: "%#{type.model.sanitize_sql_like(query)}%").limit(PER_TYPE_LIMIT)
    end

    def scope_for(type)
      type.includes.any? ? type.model.includes(*type.includes) : type.model.all
    end

    def result_for(type, record)
      { section: type.section }.merge(send("describe_#{type.model.model_name.element}", record))
    end

    def describe_user(user)
      {
        name: user.full_name,
        subtitle: "#{user.email} • #{user.pd_id}",
        url: admin_user_path(user),
        badge: user.access_level,
        tone: helpers.access_level_tone(user.access_level)
      }
    end

    def describe_service(service)
      {
        name: service.name,
        subtitle: "#{service.service_keys.size} keys • #{service.status}",
        url: admin_service_path(service),
        badge: service.status,
        tone: helpers.account_status_tone(service.status)
      }
    end

    def describe_domain(domain)
      describe_checked(domain, domain.domain, admin_domain_path(domain))
    end

    def describe_url(url)
      describe_checked(url, url.url.truncate(60), admin_url_path(url))
    end

    def describe_phone_number(phone)
      describe_checked(phone, phone.phone_number, admin_phone_number_path(phone))
    end

    def describe_email(email)
      describe_checked(email, email.email, admin_email_path(email))
    end

    def describe_checked(record, name, url)
      classification = record.classification || "unknown"
      {
        name: name,
        subtitle: record.classification || "unchecked",
        url: url,
        badge: classification,
        tone: helpers.verdict_tone(classification)
      }
    end
  end
end
