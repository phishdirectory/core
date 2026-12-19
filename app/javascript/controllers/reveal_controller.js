import { Controller } from "@hotwired/stimulus"

// Seamrail's reveal on scroll: each [data-reveal] block fades, unblurs and
// settles once, when it first comes into view. A [data-reveal-trigger]
// block does not fade: it only starts the wipes and rails inside it.
// Nothing loops. Without this
// controller (no JavaScript) every block shows at rest, and under
// prefers-reduced-motion the CSS drops the transition and shows the end state.
export default class extends Controller {
  connect() {
    if (!("IntersectionObserver" in window)) return

    this.observer = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue
        entry.target.classList.add("is-in")
        this.observer.unobserve(entry.target)
      }
    }, { rootMargin: "0px 0px -10% 0px", threshold: 0.15 })

    // A block the visitor can already see stays at rest, so the page never
    // fades text that has painted. Only the blocks further down wait.
    for (const block of this.element.querySelectorAll("[data-reveal], [data-reveal-trigger]")) {
      const { top, bottom } = block.getBoundingClientRect()
      if (top < window.innerHeight && bottom > 0) {
        block.classList.add("is-in")
      } else {
        this.observer.observe(block)
      }
    }
    this.element.classList.add("reveal-ready")
  }

  disconnect() {
    this.observer?.disconnect()
  }
}
