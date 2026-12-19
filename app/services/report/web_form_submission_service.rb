# frozen_string_literal: true

module Report
  # Fills in a provider's abuse form with headless Chrome (Ferrum).
  #
  # Web form submissions are inherently fragile as forms change. Each handler
  # is specific to a provider's form structure. A provider without a handler
  # is skipped, and a form that stops confirming submissions alerts the team
  # once its attempts run out.
  class WebFormSubmissionService < DeliveryService
    # Handler => patterns in the contact name that select it. Namecheap has
    # none on purpose: its form has a CAPTCHA, so it is reported by hand.
    HANDLERS = {
      "godaddy" => [ "godaddy" ]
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
      Report::TeamNotificationMailer.with(submission: submission, error: error.message).delivery_failure.deliver_later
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
  end
end
