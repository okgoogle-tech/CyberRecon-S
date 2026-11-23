"""
Playwright standalone test for Landing Page Final CTA card reveal.
Verifies that scrolling the landing page in 300px steps without any test helpers
or mock DOM overrides triggers the IntersectionObserver reveal of #final-cta-card,
transitioning opacity to 1.0 and adding the is-revealed class at both 1440x900 and 390x844 viewports.
"""

import time
import pytest

pytestmark = pytest.mark.e2e


def test_landing_final_cta_reveal_desktop(e2e_live_server, e2e_browser):
    """Assert #final-cta-card reveals and reaches opacity 1.0 on 300px step scroll on 1440x900 desktop."""
    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    page.goto(f"{e2e_live_server}/", wait_until="domcontentloaded")
    page.wait_for_selector("#final-cta-card")

    # Scroll down in real 300px steps
    for _ in range(20):
        page.evaluate("window.scrollBy(0, 300)")
        time.sleep(0.08)

    # Allow CSS transition to complete
    time.sleep(0.7)

    # Check that #final-cta-card has is-revealed class and computed opacity is 1
    cta = page.locator("#final-cta-card")
    classes = cta.get_attribute("class") or ""
    assert "is-revealed" in classes, f"Expected #final-cta-card to have is-revealed, got classes: {classes}"

    opacity = page.evaluate("window.getComputedStyle(document.getElementById('final-cta-card')).opacity")
    assert float(opacity) >= 0.99, f"Expected opacity 1.0, got {opacity}"

    context.close()


def test_landing_final_cta_reveal_mobile(e2e_live_server, e2e_browser):
    """Assert #final-cta-card reveals and reaches opacity 1.0 on 300px step scroll on 390x844 mobile."""
    context = e2e_browser.new_context(viewport={"width": 390, "height": 844})
    page = context.new_page()
    page.goto(f"{e2e_live_server}/", wait_until="domcontentloaded")
    page.wait_for_selector("#final-cta-card")

    # Scroll down in real 300px steps
    for _ in range(25):
        page.evaluate("window.scrollBy(0, 300)")
        time.sleep(0.08)

    # Allow CSS transition to complete
    time.sleep(0.7)

    cta = page.locator("#final-cta-card")
    classes = cta.get_attribute("class") or ""
    assert "is-revealed" in classes, f"Expected #final-cta-card to have is-revealed on mobile, got classes: {classes}"

    opacity = page.evaluate("window.getComputedStyle(document.getElementById('final-cta-card')).opacity")
    assert float(opacity) >= 0.99, f"Expected opacity 1.0 on mobile, got {opacity}"

    context.close()
