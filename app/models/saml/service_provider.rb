# frozen_string_literal: true

module Saml
  class ServiceProvider < ApplicationRecord
    include SoftDeletable
    include EncodedIds::UuidIdentifiable

    self.table_name = "saml_service_providers"

    set_public_id_prefix "ssp"

    has_paper_trail

    belongs_to :service, optional: true
    has_many :authentications, class_name: "Saml::Authentication",
             foreign_key: :service_provider_id,
             dependent: :destroy,
             inverse_of: :service_provider

    validates :name, presence: true
    validates :entity_id, presence: true, uniqueness: { conditions: -> { kept } }
    validates :assertion_consumer_service_url, presence: true
    validates :name_id_format, presence: true

    scope :enabled, -> { where(enabled: true) }

    NAME_ID_FORMATS = {
      email: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
      persistent: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
      transient: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
      unspecified: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
    }.freeze

    # saml_idp builds the NameID Format URN from the SAML version and the key,
    # so the shape has to be { version => { key => getter } }. Giving it the
    # URN string directly does not work. Keeping the version here is what makes
    # emailAddress come out as 1.1 rather than 2.0.
    NAME_ID_BUILDERS = {
      NAME_ID_FORMATS[:email] => [ "1.1", :email_address, ->(user) { user.email } ],
      NAME_ID_FORMATS[:persistent] => [ "2.0", :persistent, ->(user) { user.pd_id } ],
      NAME_ID_FORMATS[:transient] => [ "2.0", :transient, ->(_user) { SecureRandom.uuid } ],
      NAME_ID_FORMATS[:unspecified] => [ "1.1", :unspecified, ->(user) { user.email } ]
    }.freeze

    # The user values a provider's attribute_statement may name.
    ATTRIBUTE_SOURCES = {
      "id" => ->(user) { user.id },
      "email" => ->(user) { user.email },
      "email_verified" => ->(user) { user.email_verified? },
      "pd_id" => ->(user) { user.pd_id },
      "public_id" => ->(user) { user.public_id },
      "username" => ->(user) { user.username },
      "first_name" => ->(user) { user.first_name },
      "last_name" => ->(user) { user.last_name },
      "full_name" => ->(user) { user.full_name },
      "access_level" => ->(user) { user.access_level },
      "staff" => ->(user) { user.staff? },
      "pd_dev" => ->(user) { user.pd_dev? }
    }.freeze

    # The provider that may receive assertions for this entity ID: enabled,
    # and not discarded (the default scope hides discarded rows).
    def self.find_usable(entity_id)
      enabled.find_by(entity_id: entity_id)
    end

    def name_id_for(user)
      _version, _key, getter = name_id_builder
      getter.call(user)
    end

    # The name_id_formats option saml_idp expects for this provider.
    def name_id_formats
      version, key, getter = name_id_builder
      { version => { key => getter } }
    end

    # saml_idp expects { friendly_name => { name:, name_format:, getter: } },
    # not { friendly_name => value }. The values are already computed per user,
    # so each one becomes a getter that ignores the principal and returns it.
    def saml_attributes_for(user)
      attributes_for(user).each_with_object({}) do |(name, value), attrs|
        next if value.blank?

        attrs[name] = { getter: ->(_principal) { value } }
      end
    end

    # SHA256 fingerprint of the provider certificate, which saml_idp needs
    # alongside the certificate itself before it will check a request signature.
    def certificate_fingerprint
      return nil if certificate.blank?

      SamlIdp::Fingerprint.certificate_digest(certificate, :sha256)
    rescue OpenSSL::X509::CertificateError
      nil
    end

    # The attributes sent in every assertion, plus the provider's
    # attribute_statement, which maps an attribute name to one of
    # ATTRIBUTE_SOURCES. The source is typed by an admin, so it is looked up
    # in that list and never sent to the user object as a method name.
    def attributes_for(user)
      base_attributes = {
        "email" => user.email,
        "pd_id" => user.pd_id,
        "name" => user.full_name,
        "first_name" => user.first_name,
        "last_name" => user.last_name
      }

      custom_attrs = attribute_statement.to_h.to_h do |name, source|
        getter = ATTRIBUTE_SOURCES[source.to_s]
        log_unknown_attribute_source(name, source) unless getter
        [ name, getter&.call(user) ]
      end

      base_attributes.merge(custom_attrs.compact)
    end

    def log_authentication(user:, session_index:, status:, ip_address: nil, user_agent: nil, error_message: nil)
      authentications.create!(
        user: user,
        session_index: session_index,
        name_id: name_id_for(user),
        authn_context: authn_context_class_ref,
        ip_address: ip_address,
        user_agent: user_agent,
        status: status,
        error_message: error_message
      )
    end

    private

    def log_unknown_attribute_source(name, source)
      Rails.logger.warn(
        "[saml] provider #{self.name} (#{public_id}) dropped attribute #{name}: " \
        "source #{source.inspect} is not in ATTRIBUTE_SOURCES"
      )
    end

    def name_id_builder
      NAME_ID_BUILDERS.fetch(name_id_format) { NAME_ID_BUILDERS.fetch(NAME_ID_FORMATS[:email]) }
    end
  end
end
