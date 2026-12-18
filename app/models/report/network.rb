# frozen_string_literal: true

module Report
  # One spelling for the hostnames and addresses that DNS, RDAP and the abuse
  # contact patterns exchange, so a match never fails on case or a trailing dot.
  module Network
    module_function

    def hostname(name)
      name.to_s.strip.downcase.chomp(".").presence
    end

    def hostnames(names)
      Array(names).filter_map { |name| hostname(name) }.uniq
    end

    # @return [IPAddr, nil] the parsed address or CIDR block
    def ip(address)
      IPAddr.new(address.to_s.strip)
    rescue IPAddr::Error
      nil
    end
  end
end
