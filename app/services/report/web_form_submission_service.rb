# frozen_string_literal: true

module Report
  # Fills in a provider's abuse form with headless Chrome (Ferrum).
  #
  # Web form submissions are inherently fragile as forms change. Each handler
  # is specific to a provider's form structure. A provider without a handler
  # is skipped, and a form that stops confirming submissions alerts the team
  # once its attempts run out.
  class WebFormSubmissionService < DeliveryService
    # Handler => patterns in the contact name that select it.
    HANDLERS = {
      "cloudflare" => [ "cloudflare" ],
      "godaddy" => [ "godaddy" ],
      "namecheap" => [ "namecheap" ],
      "porkbun" => [ "porkbun" ],
      "namesilo" => [ "namesilo" ],
      "hostinger" => [ "hostinger" ],
      "vercel" => [ "vercel" ]
    }.freeze

    def deliver
      handler = abuse_contact.handler_in(HANDLERS)

      unless handler
        log_info("No automated handler for #{abuse_contact.name}, skipping")
        return :skipped
      end

      send("submit_#{handler}")
    end

    def permanently_failed(error)
      Report::TeamNotificationMailer.with(submission: submission, error: error.message).web_form_failure.deliver_later
    end

    private

    # Opens the form, lets the block fill and submit it, then checks the page
    # for one of the confirmation phrases.
    def submit_form(confirmations)
      browser = Ferrum::Browser.new(headless: true, timeout: 30, window_size: [ 1280, 800 ])

      begin
        browser.goto(abuse_contact.web_form_url)
        browser.network.wait_for_idle
        yield browser
        browser.network.wait_for_idle(timeout: 10)

        confirmed = confirmations.any? { |phrase| browser.body.include?(phrase) }
      ensure
        browser.quit
      end

      submission.record_response!(status_code: confirmed ? 200 : 400, body: "Web form submitted via browser automation")
      raise ServiceError, "#{abuse_contact.name} form did not confirm the submission" unless confirmed

      :sent
    end

    def type_into(browser, selector, text)
      browser.at_css(selector)&.focus&.type(text)
    end

    # https://abuse.cloudflare.com/
    def submit_cloudflare
      submit_form([ "Thank you", "submitted" ]) do |browser|
        type_into(browser, 'input[name="urls"]', payload.target_url)
        type_into(browser, 'input[name="email"]', report_case.email_address)
        type_into(browser, 'textarea[name="justification"]', report_text)
        browser.at_css('select[name="abuse_type"]')&.select("phishing")
        browser.at_css('button[type="submit"]')&.click
      end
    end

    # https://supportcenter.godaddy.com/AbuseReport asks for the abuse type on
    # a first step.
    def submit_godaddy
      submit_form([ "Thank you", "received" ]) do |browser|
        browser.at_css('input[value="phishing"]')&.click
        browser.at_css('button[data-testid="continue"]')&.click
        browser.network.wait_for_idle(timeout: 5)

        type_into(browser, 'input[name="domain"]', payload.domain)
        type_into(browser, 'input[name="url"]', payload.target_url)
        type_into(browser, 'input[name="email"]', report_case.email_address)
        type_into(browser, 'textarea[name="details"]', report_text)
        browser.at_css('button[type="submit"]')&.click
      end
    end

    # https://porkbun.com/abuse
    def submit_porkbun
      submit_form([ "Thank you", "submitted" ]) do |browser|
        type_into(browser, 'input[name="domain"]', payload.domain)
        type_into(browser, 'input[name="email"]', report_case.email_address)
        browser.at_css('select[name="type"]')&.select("phishing")
        type_into(browser, 'textarea[name="message"]', report_text)
        browser.at_css('button[type="submit"]')&.click
      end
    end

    # https://new.namesilo.com/phishing_report.php
    def submit_namesilo
      submit_form([ "Thank you", "submitted" ]) do |browser|
        type_into(browser, 'input[name="domain"]', payload.domain)
        type_into(browser, 'input[name="url"]', payload.target_url)
        type_into(browser, 'input[name="email"]', report_case.email_address)
        type_into(browser, 'textarea[name="comments"]', report_text)
        browser.at_css('button[type="submit"], input[type="submit"]')&.click
      end
    end

    # https://www.hostinger.com/report-abuse
    def submit_hostinger
      submit_form([ "Thank you", "received" ]) do |browser|
        type_into(browser, 'input[name="domain"]', payload.domain)
        type_into(browser, 'input[name="url"]', payload.target_url)
        type_into(browser, 'input[name="email"]', report_case.email_address)
        browser.at_css('select[name="type"]')&.select("Phishing")
        type_into(browser, 'textarea[name="description"]', report_text)
        browser.at_css('button[type="submit"]')&.click
      end
    end

    # https://vercel.com/abuse
    def submit_vercel
      submit_form([ "Thank you", "received" ]) do |browser|
        type_into(browser, 'input[name="url"]', payload.target_url)
        type_into(browser, 'input[name="email"]', report_case.email_address)
        browser.at_css('select[name="category"]')&.select("Phishing")
        type_into(browser, 'textarea[name="description"]', report_text)
        browser.at_css('button[type="submit"]')&.click
      end
    end

    # Namecheap's form has a CAPTCHA, so it is reported by hand.
    def submit_namecheap
      log_info("Namecheap requires CAPTCHA - skipping automation")
      :skipped
    end

    def report_text
      <<~TEXT.strip
        [Automated Report from #{Report::Identity::ORG}]

        Phishing URL: #{payload.target_url}
        Domain: #{payload.domain}
        Classification: #{payload.classification || 'phishing'}
        Confidence: #{payload.confidence_percent}%
        Detection Sources: #{payload.sources_text}
        Case Reference: #{payload.case_reference}

        This is an automated report generated by #{Report::Identity::ORG}, a collaborative phishing detection service.

        For questions or updates about this report, please contact:
        - Support: #{Report::Identity::SUPPORT_EMAIL}
        - Case Email: #{report_case.email_address}

        Thank you for your prompt action in removing this malicious content.
      TEXT
    end
  end
end
