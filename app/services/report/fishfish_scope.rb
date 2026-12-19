# frozen_string_literal: true

module Report
  # Whether FishFish wants a report of this site.
  #
  # FishFish lists what spreads on Discord and chat communities like it. Its
  # moderators review each report by hand, so a report outside that scope
  # only costs them time. Their rule, in their words: a Steam phishing page
  # is in scope, a USPS text message campaign and an Instagram login page
  # are not, because nobody spreads those on Discord.
  #
  # Clef 2 reads the URL and what the page shows, and answers one yes or no
  # question. A second question names what the page imitates, so a person
  # who reads the stored answer can see why.
  class FishfishScope
    include Report::Logging

    # Clef answers with the probability of yes. Near 0.5 it is not sure, and
    # a report it is not sure about does not go.
    THRESHOLD = 0.5

    MAX_PAGE_TEXT = 4000
    MAX_TITLE = 200
    MAX_URL = 500

    QUESTIONS = {
      in_scope: {
        type: "noul",
        instructions: "Is this page likely to be spread through Discord or a chat community like it? " \
                      "Yes for a fake Discord login, a Discord Nitro or Steam gift, a login page of Steam, " \
                      "Roblox or another game platform, and a crypto or NFT giveaway aimed at the members " \
                      "of a server. No for a page that arrives by text message or email, such as a parcel " \
                      "delivery, bank, tax, or webmail page, and no for a login page of Instagram, Facebook " \
                      "or another social network."
      },
      target: {
        type: "choice",
        instructions: "What does the page imitate or offer?",
        criteria: {
          discord: "Discord: a login, Nitro, a bot or a server verification",
          gaming: "Steam, Roblox, Epic Games or another game platform, or game items",
          crypto: "A crypto wallet, exchange, airdrop or NFT",
          social_network: "Instagram, Facebook, TikTok, X or another social network",
          delivery: "A parcel, postal or toll service",
          finance: "A bank, a card, a payment service or a tax office",
          email_account: "A webmail, Microsoft, Google or Apple account",
          other: "Anything else"
        }
      }
    }.freeze

    Result = Data.define(:probability, :target, :page_read) do
      def in_scope? = probability >= THRESHOLD

      def to_h = { in_scope: in_scope?, probability: probability.round(3), target: target, page_read: page_read }
    end

    attr_reader :logger

    def initialize(payload, logger: Rails.logger)
      @payload = payload
      @logger = logger
    end

    # @return [Result]
    # @raise [Phish::BaseService::ServiceError] when Clef cannot answer
    def check
      page = read_page
      answers = Phish::ClefService.new(logger: logger).ask(state: state(page), questions: QUESTIONS)

      probability = answers.dig("in_scope", "noul")
      raise Phish::BaseService::ServiceError, "clef gave no answer for in_scope" unless probability.is_a?(Numeric)

      Result.new(probability: probability.to_f, target: answers.dig("target", "choice"), page_read: page.present?)
    end

    private

    attr_reader :payload

    def state(page)
      url = sendable(payload.target_url)
      final_url = sendable(page[:url]) if page

      [
        "URL: #{url}",
        ("Final URL: #{final_url}" if final_url && final_url != url),
        ("Page title: #{page[:title].truncate(MAX_TITLE)}" if page && page[:title].present?),
        (page ? "Page text: #{page[:text]}" : "The page could not be read. Judge from the URL.")
      ].compact.join("\n")
    end

    # User info, a query string or a fragment can hold a password, a magic
    # link or a reset token, so Cloudflare gets the URL without them, as it
    # does for a scan. The page itself is read at its full URL.
    def sendable(url) = Phish::Url.without_secrets(url).truncate(MAX_URL)

    # A page that is down or refuses us still has a URL to judge from, and
    # the name of a phishing domain often says what it imitates.
    def read_page
      snapshot = Iok::PageSnapshot.capture(payload.target_url, logger: logger, fetch_assets: false)
      document = Nokogiri::HTML5(snapshot.values_for("dom").first.to_s)
      document.css("script, style, noscript, template").remove

      text = (document.at_css("body") || document).text.squish.truncate(MAX_PAGE_TEXT)

      { url: snapshot.url, title: snapshot.values_for("title").first, text: text }
    rescue Iok::PageSnapshot::FetchError => e
      log_info("Could not read #{payload.target_url} for the FishFish scope: #{e.message}")
      nil
    end
  end
end
