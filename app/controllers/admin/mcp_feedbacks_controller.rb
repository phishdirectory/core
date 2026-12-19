# frozen_string_literal: true

module Admin
  # Reports from MCP agents about the tools (pd_feedback, McpFeedback).
  #
  # The list shows open reports grouped by fingerprint: one row per problem,
  # with the number of open reports and the newest date. Mark resolved closes
  # every open report of a group. A later report with the same fingerprint
  # is open, so the group shows again with a count of 1.
  #
  # Agent text is shown as plain text only (ERB escapes it). Never render it
  # as Markdown or HTML.
  class McpFeedbacksController < BaseController
    # The tool filter value for reports about the whole server (tool is nil).
    WHOLE_SERVER = "none"

    PER_PAGE = 50

    def index
      @tool = params[:tool].presence
      @category = params[:category].presence.presence_in(McpFeedback::CATEGORIES)

      open = filtered(McpFeedback.unresolved)
      @groups = open.group(:fingerprint)
                    .select("fingerprint, COUNT(*) AS reports_count, MAX(created_at) AS newest_at, " \
                            "BOOL_OR(blocked) AS any_blocked")
                    .order("newest_at DESC")
                    .page(params[:page]).per(PER_PAGE)
      @newest = newest_reports(@groups.map(&:fingerprint))

      @open_count = McpFeedback.unresolved.count
      @blocked_count = McpFeedback.unresolved.where(blocked: true).count
      @tools = (McpTools.names | McpFeedback.unresolved.distinct.where.not(tool: nil).pluck(:tool)).sort
    end

    def show
      @feedback = McpFeedback.includes(:user, :oauth_application, :resolved_by).find_by_public_id!(params[:id])
      @group = McpFeedback.unresolved.where(fingerprint: @feedback.fingerprint)
                          .where.not(id: @feedback.id).includes(:user).order(created_at: :desc).limit(50)
    end

    def resolve
      fingerprint = params[:fingerprint].to_s
      count = McpFeedback.resolve_group!(fingerprint, by: current_user)

      if count.zero?
        redirect_to admin_mcp_feedbacks_path, alert: "No open reports in that group."
      else
        redirect_to admin_mcp_feedbacks_path, notice: "#{count} #{'report'.pluralize(count)} marked resolved."
      end
    end

    private

    def filtered(scope)
      scope = scope.where(category: @category) if @category
      if @tool == WHOLE_SERVER
        scope = scope.where(tool: nil)
      elsif @tool
        scope = scope.where(tool: @tool)
      end
      scope
    end

    # The newest open report of each group, which the row shows and links to.
    def newest_reports(fingerprints)
      return {} if fingerprints.empty?

      McpFeedback.unresolved.where(fingerprint: fingerprints)
                 .select("DISTINCT ON (fingerprint) mcp_feedbacks.*")
                 .order(:fingerprint, created_at: :desc)
                 .index_by(&:fingerprint)
    end
  end
end
