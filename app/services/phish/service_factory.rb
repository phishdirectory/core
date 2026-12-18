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
      cloudflare_radar: "Phish::CloudflareRadarService"
      apivoid: "Phish::ApivoidService",
      iok: "Phish::IokService"
    }.freeze

    class UnknownService < ArgumentError; end

    def self.clean_means_no_finding?(name)
      SERVICES[name.to_s.to_sym]&.constantize&.clean_means_no_finding || false
    end

    def self.build(name, logger: Rails.logger)
      class_name = SERVICES[name.to_sym] or raise UnknownService, "Unknown service: #{name}"
      class_name.constantize.new(logger: logger)
    end
  end
end
