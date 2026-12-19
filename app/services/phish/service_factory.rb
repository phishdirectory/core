# frozen_string_literal: true

module Phish
  # Every vendor integration, by the name used in scoring weights, verdict
  # sources and retry jobs.
  class ServiceFactory
    SERVICES = {
      walshy: "Phish::WalshyService",
      google_safe_browsing: "Phish::GoogleSafeBrowsingService",
      virustotal: "Phish::VirustotalService",
      urlscan: "Phish::UrlscanService",
      fish_fish: "Phish::FishFishService",
      sinking_yachts: "Phish::SinkingYachtsService",
      openphish: "Phish::OpenphishService",
      phishdestroy: "Phish::PhishdestroyService",
      ipqualityscore: "Phish::IpqualityscoreService",
      emailrep: "Phish::EmailrepService",
      pulsedive: "Phish::PulsediveService",
      checkphish: "Phish::CheckphishService",
      urldna: "Phish::UrldnaService",
      hybrid_analysis: "Phish::HybridAnalysisService",
      cloudflare_radar: "Phish::CloudflareRadarService",
      apivoid: "Phish::ApivoidService",
      iok: "Phish::IokService"
    }.freeze

    # How each vendor writes its own name, for text people read.
    DISPLAY_NAMES = {
      walshy: "Walshy",
      google_safe_browsing: "Google Safe Browsing",
      virustotal: "VirusTotal",
      urlscan: "urlscan.io",
      fish_fish: "FishFish",
      sinking_yachts: "Sinking Yachts",
      openphish: "OpenPhish",
      phishdestroy: "PhishDestroy",
      ipqualityscore: "IPQualityScore",
      emailrep: "EmailRep",
      pulsedive: "Pulsedive",
      checkphish: "CheckPhish",
      urldna: "urlDNA",
      hybrid_analysis: "Hybrid Analysis",
      cloudflare_radar: "Cloudflare Radar",
      apivoid: "APIVoid",
      iok: "IOK"
    }.freeze

    class UnknownService < ArgumentError; end

    def self.clean_means_no_finding?(name)
      SERVICES[name.to_s.to_sym]&.constantize&.clean_means_no_finding || false
    end

    def self.build(name, logger: Rails.logger)
      class_name = SERVICES[name.to_sym] or raise UnknownService, "Unknown service: #{name}"
      class_name.constantize.new(logger: logger)
    end

    # A name that is not a vendor key (a trusted source, or a name stored
    # before keys were used) is already written for people, so it stays.
    # The lookup ignores case and underscores, so "FishFish", "fishfish"
    # and "fish_fish" all name one vendor.
    def self.display_name(name)
      key = name.to_s.downcase.delete("_ ")
      DISPLAY_NAMES.find { |vendor, _| vendor.to_s.delete("_") == key }&.last ||
        (name.to_s.match?(/\A[a-z0-9_]+\z/) ? name.to_s.titleize : name.to_s)
    end
  end
end
