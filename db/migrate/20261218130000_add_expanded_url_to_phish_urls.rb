# frozen_string_literal: true

# Where a shortened link leads. A URL check expands the link and checks the
# destination, and a report about it goes to the destination's providers.
class AddExpandedUrlToPhishUrls < ActiveRecord::Migration[8.1]
  def change
    add_column :phish_urls, :expanded_url, :string
  end
end
