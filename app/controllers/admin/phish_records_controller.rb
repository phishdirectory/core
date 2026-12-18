# frozen_string_literal: true

module Admin
  # Index and show for one kind of checked value (domain, URL, email, phone
  # number). A subclass names its record class and index columns with
  # `manages`. Templates are shared; what differs is a partial in the
  # subclass's view folder: _row, _details and _external_tools, and optionally
  # _banner, _extras and _aside.
  class PhishRecordsController < BaseController
    RecordConfig = Struct.new(:record_class, :title, :singular, :plural, :columns, :includes, :heading, keyword_init: true)

    class_attribute :record_config

    helper_method :record_config, :record_value, :record_path, :records_path

    def self.manages(record_class, title:, singular:, plural:, columns:, includes: [], heading: nil)
      self.record_config = RecordConfig.new(record_class:, title:, singular:, plural:, columns:, includes: [ :verdict, *includes ], heading:)
    end

    def index
      @records = record_config.record_class.includes(*record_config.includes).order(created_at: :desc).page(params[:page])
    end

    def show
      @record = record_config.record_class.find_by_public_id!(params[:id])
      @xarf_report = generate_xarf_report(@record)
    end

    private

    # Only domains and URLs have an X-ARF report.
    def generate_xarf_report(_record)
      nil
    end

    def record_value(record)
      record.public_send(record_config.record_class.model_name.element)
    end

    def record_path(record)
      public_send("admin_#{record_config.record_class.model_name.element}_path", record)
    end

    def records_path
      public_send("admin_#{record_config.record_class.model_name.element.pluralize}_path")
    end
  end
end
