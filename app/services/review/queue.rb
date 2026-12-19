# frozen_string_literal: true

module Review
  # The classification queue of one trusted person: what waits for them, and
  # their counts. The dashboard and the review tools both read it.
  class Queue
    # Scam categories exist for web content only.
    CLASSIFIABLE_KINDS = %w[domain url].freeze

    # The most items one call gives.
    MAX_ITEMS = 50

    # Finds a domain or a URL by its public ID. Any other prefix is not found,
    # so a review tool cannot reach an email or a phone number.
    #
    # @raise [ActiveRecord::RecordNotFound]
    def self.find_item(public_id)
      model = models.find { |candidate| public_id.to_s.start_with?("#{candidate.public_id_prefix}_") }
      raise ActiveRecord::RecordNotFound, "Unknown review item: #{public_id.inspect}" unless model

      model.find_by_public_id!(public_id)
    end

    def self.models = CLASSIFIABLE_KINDS.map { |kind| Phish::Observable.kind(kind) }

    def initialize(user)
      @user = user
    end

    # The next item for this person. Domains come before URLs.
    def next_item
      self.class.models.lazy.filter_map { |model| model.classification_queue_for(@user, limit: 1).first }.first
    end

    # Items for this person, oldest first. Each kind gives at most half of
    # the limit (rounded up), and the merged list is cut to the limit. A limit
    # below 1 or above MAX_ITEMS is moved to the nearest of the two, and nil
    # counts as 1.
    def items(limit:)
      limit = limit.to_i.clamp(1, MAX_ITEMS)
      per_kind = (limit / CLASSIFIABLE_KINDS.size.to_f).ceil
      self.class.models.flat_map { |model| model.classification_queue_for(@user, limit: per_kind).to_a }
                .sort_by(&:created_at).first(limit)
    end

    # How many items wait for this person, skipped items included.
    def count
      self.class.models.sum { |model| model.needs_classification.not_classified_by(@user).count }
    end

    def stats
      {
        total_domains_pending: Phish::Domain.needs_classification.count,
        total_urls_pending: Phish::Url.needs_classification.count,
        my_classifications_today: @user.scam_classifications.where("created_at >= ?", Time.current.beginning_of_day).count,
        my_total_classifications: @user.scam_classifications.count
      }
    end
  end
end
