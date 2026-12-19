# frozen_string_literal: true

# Makes a malicious value safe to show: no client turns it into a link, and
# nobody opens it by a click. Hosts get "[.]" for every dot, and the http and
# https schemes become hxxp and hxxps. Phone numbers stay as they are.
#
#   Defang.value("url", "https://evil.example.com/a.php") # => "hxxps://evil[.]example[.]com/a.php"
module Defang
  module_function

  def value(kind, value)
    value = value.to_s
    case kind.to_s
    when "domain" then host(value)
    when "url" then url(value)
    when "email" then email(value)
    else value
    end
  end

  def host(value) = value.to_s.gsub(".", "[.]")

  # Only the scheme and the authority (user info, host and port) change. The
  # path keeps its dots, so "login.php" stays readable.
  def url(value)
    match = value.to_s.match(%r{\A(https?)://([^/?#]*)(.*)\z}im)
    return host(value) unless match

    "#{match[1].downcase.sub("http", "hxxp")}://#{host(match[2])}#{match[3]}"
  end

  def email(value)
    local, at, domain = value.to_s.rpartition("@")
    return host(value) if at.empty?

    "#{local}@#{host(domain)}"
  end
end
