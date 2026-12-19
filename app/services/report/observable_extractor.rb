# frozen_string_literal: true

# Finds the values we can check in text that a person wrote: URLs, domains,
# email addresses and phone numbers in E.164 format. Every candidate goes
# through its kind's normalize and valid_value?, so this only finds
# candidates and never decides what a valid value is.
#
# People often post a value defanged ("hxxps://evil[.]com"), so the text is
# refanged first.
class Report::ObservableExtractor
  URL = %r{\bhttps?://[^\s<>"'`|\\^{}]+}i
  EMAIL = /\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b/i
  PHONE = /(?<![\w+])\+[1-9]\d{1,14}\b/
  DOMAIN = /\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/i

  # Characters a sentence puts after a link that are not part of it.
  TRAILING = /[.,;:!?)\]}*_~]+\z/

  def self.call(text, limit: Report::Intake::MAX_OBSERVABLES) = new(text).call(limit: limit)

  def initialize(text)
    @text = refang(text.to_s)
  end

  # [{ "kind" => "url", "value" => "https://evil.example/" }, ...]
  def call(limit:)
    rest = @text.dup
    found = []

    add = lambda do |kind, candidate|
      model = Phish::Observable.kind(kind)
      value = model.normalize(candidate)
      found << { "kind" => kind, "value" => value } if model.valid_value?(value)
    end

    # URLs and emails first, and cut out of the text, so their hosts do not
    # come back as bare domains.
    rest = rest.gsub(URL) do |url|
      add.call("url", url.sub(TRAILING, ""))
      " "
    end
    rest = rest.gsub(EMAIL) do |email|
      add.call("email", email)
      " "
    end
    rest.scan(PHONE) { |phone| add.call("phone_number", phone) }
    rest.scan(DOMAIN) { add.call("domain", Regexp.last_match[0]) }

    found.uniq.first(limit)
  end

  private

  def refang(text)
    text
      .gsub(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/i, ".")
      .gsub(/\[@\]|\[at\]/i, "@")
      .gsub(/\bhxxp(s?)/i, 'http\1')
  end
end
