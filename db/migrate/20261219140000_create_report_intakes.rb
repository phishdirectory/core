# frozen_string_literal: true

# A report that somebody sent us from outside the app, such as a post in the
# Discord #report forum. Each row is one post, so a post is read only once.
# `source` says where it came from, so a web form can use the same table.
class CreateReportIntakes < ActiveRecord::Migration[8.1]
  def change
    create_table :report_intakes, id: :uuid, default: -> { "gen_random_uuid()" } do |t|
      t.string   :source, null: false
      # The thread id for a Discord post.
      t.string   :external_id, null: false
      t.string   :message_id
      t.string   :author_id
      t.string   :author_name
      # A truncated copy of what the person wrote. Untrusted.
      t.text     :body
      # [{ "kind" => "url", "value" => "https://..." }], at most 10.
      t.jsonb    :observables, default: [], null: false
      t.string   :status, null: false
      t.datetime :replied_at
      # The last reply that failed for a reason that can pass. Such a post
      # goes behind the others, so it cannot take every reply of a run.
      t.datetime :reply_attempted_at

      t.timestamps
    end

    add_index :report_intakes, %i[source external_id], unique: true
    add_index :report_intakes, :created_at, where: "replied_at IS NULL", name: "index_report_intakes_awaiting_reply"
  end
end
