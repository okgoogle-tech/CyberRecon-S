"""Playwright E2E tests for Step 6: Navbar Search 40px Icon Button and Signal Cursor."""
import pytest
from pathlib import Path

pytestmark = pytest.mark.e2e


def _register_and_login(page, base_url):
    import time
    uid = int(time.time() * 1000) % 10000000
    page.goto(f"{base_url}/register")
    page.fill("#username", f"cursor_user_{uid}")
    page.fill("#email", f"cursor_{uid}@example.com")
    page.fill("#password", "Password123!")
    page.fill("#confirm_password", "Password123!")
    page.click("button[type='submit']")

    page.goto(f"{base_url}/login")
    page.fill("#email", f"cursor_{uid}@example.com")
    page.fill("#password", "Password123!")
    page.click("button[type='submit']")
    page.wait_for_url("**/dashboard")


def test_navbar_search_button_40px_and_palette(e2e_live_server, e2e_browser):
    """Verify navbar search button is a 40px icon button and opens command palette with actions."""
    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()

    # Login first
    _register_and_login(page, e2e_live_server)

    # 1. 40px icon button validation
    btn = page.locator("#cmd-palette-btn")
    assert btn.count() == 1, "Missing #cmd-palette-btn in navbar"
    box = btn.bounding_box()
    assert box is not None
    assert abs(box["width"] - 40.0) <= 2.0, f"Expected 40px width, got {box['width']}"
    assert abs(box["height"] - 40.0) <= 2.0, f"Expected 40px height, got {box['height']}"

    # Tooltip / aria-label check
    title = btn.get_attribute("title") or ""
    aria = btn.get_attribute("aria-label") or ""
    assert "Search - Ctrl K" in title or "Search - Ctrl K" in aria, f"Expected tooltip 'Search - Ctrl K', got title='{title}', aria='{aria}'"

    # 2. Click opens palette
    modal = page.locator("#cmd-palette-modal")
    assert not modal.is_visible()
    btn.click()
    page.wait_for_selector("#cmd-palette-modal.show, #cmd-palette-modal.active", timeout=3000)
    assert modal.is_visible()
    assert modal.get_attribute("aria-hidden") == "false"

    # 3. Actions present in palette
    actions = page.locator("#cmd-results-list .cmd-item")
    action_texts = [actions.nth(i).inner_text().lower() for i in range(actions.count())]
    assert any("new assessment" in t for t in action_texts), "Palette missing 'New assessment'"
    assert any("reassess latest" in t for t in action_texts), "Palette missing 'Reassess latest'"
    assert any("compare last two" in t for t in action_texts), "Palette missing 'Compare last two'"
    assert any("download latest report" in t for t in action_texts), "Palette missing 'Download latest report'"
    assert any("toggle theme" in t for t in action_texts), "Palette missing 'Toggle theme'"

    # 4. Search input filtering and empty state
    search_input = page.locator("#cmd-search-input")
    search_input.fill("xyznonexistentsearchterm123")
    empty_state = page.locator("#cmd-empty-state")
    page.wait_for_timeout(200)
    assert empty_state.is_visible(), "Empty state must appear when search yields 0 matches"

    # 5. Esc closes palette
    page.keyboard.press("Escape")
    page.wait_for_timeout(200)
    assert not modal.is_visible()

    # 6. Ctrl+K opens palette
    page.keyboard.press("Control+k")
    page.wait_for_timeout(200)
    assert modal.is_visible()

    context.close()


def test_signal_cursor_renders_and_follows_pointer_on_public_pages(e2e_live_server, e2e_browser):
    """Verify Signal Cursor 28px ring exists on public landing and follows mouse movement with lag."""
    context = e2e_browser.new_context(
        viewport={"width": 1440, "height": 900},
        has_touch=False
    )
    page = context.new_page()
    page.goto(f"{e2e_live_server}/")
    page.wait_for_selector("#signal-cursor-ring", timeout=4000)

    ring = page.locator("#signal-cursor-ring")
    glow = page.locator("#signal-cursor-glow")
    assert ring.count() == 1, "Signal cursor ring must exist on landing page"
    assert glow.count() == 1, "Signal cursor glow must exist on landing page"

    # Check 28px ring dimensions
    ring_box = ring.evaluate("el => ({ w: el.offsetWidth, h: el.offsetHeight })")
    assert ring_box["w"] == 28, f"Expected 28px ring width, got {ring_box['w']}"
    assert ring_box["h"] == 28, f"Expected 28px ring height, got {ring_box['h']}"

    # Move mouse and verify transform updates
    page.mouse.move(600, 350)
    page.wait_for_timeout(150)
    t1 = ring.evaluate("el => el.style.transform")
    assert "translate3d" in t1, f"Expected translate3d in transform, got: {t1}"

    page.mouse.move(200, 150)
    page.wait_for_timeout(150)
    t2 = ring.evaluate("el => el.style.transform")
    assert t1 != t2, "Ring transform must update when mouse moves"

    context.close()


def test_signal_cursor_hover_input_ping_states(e2e_live_server, e2e_browser):
    """Verify hover adds is-hovering, input adds is-input/fade, and click triggers ping."""
    context = e2e_browser.new_context(
        viewport={"width": 1440, "height": 900},
        has_touch=False
    )
    page = context.new_page()
    page.goto(f"{e2e_live_server}/")
    page.wait_for_selector("#signal-cursor-ring", timeout=4000)
    ring = page.locator("#signal-cursor-ring")

    # 1. Hover interactive element (e.g. Nav link or CTA button)
    cta = page.locator(".nav-register-btn, .hero-cta, a[href*='about']").first
    box = cta.bounding_box()
    assert box is not None
    page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    page.wait_for_timeout(150)
    cls = ring.get_attribute("class") or ""
    assert "is-hovering" in cls, f"Expected is-hovering class on interactive hover, got: {cls}"

    # 2. Hover input field
    input_el = page.locator("input#target-input, input[type='text'], input").first
    if input_el.count() > 0:
        ibox = input_el.bounding_box()
        if ibox:
            page.mouse.move(ibox["x"] + ibox["width"] / 2, ibox["y"] + ibox["height"] / 2)
            page.wait_for_timeout(150)
            cls_in = ring.get_attribute("class") or ""
            assert "is-input" in cls_in, f"Expected is-input class on input hover, got: {cls_in}"

    # 3. Click triggers ping element
    page.mouse.click(500, 400)
    ping = page.locator(".signal-cursor-ping")
    assert ping.count() >= 1, "Click must spawn .signal-cursor-ping ripple element"

    context.close()


def test_signal_cursor_absent_on_authenticated_pages(e2e_live_server, e2e_browser):
    """Verify signal cursor is NEVER rendered on authenticated application pages."""
    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()

    _register_and_login(page, e2e_live_server)

    # On /dashboard:
    page.wait_for_timeout(500)
    assert page.locator("#signal-cursor-ring").count() == 0, "Signal cursor ring must NOT exist on /dashboard"
    assert page.locator("#signal-cursor-glow").count() == 0, "Signal cursor glow must NOT exist on /dashboard"

    # On /new:
    page.goto(f"{e2e_live_server}/new")
    page.wait_for_timeout(500)
    assert page.locator("#signal-cursor-ring").count() == 0, "Signal cursor ring must NOT exist on /new"

    context.close()


def test_signal_cursor_absent_with_reduced_motion_or_touch(e2e_live_server, e2e_browser):
    """Verify Signal Cursor does not initialize when reduced-motion is active or on touch-only devices."""
    # 1. Reduced motion
    rm_context = e2e_browser.new_context(
        viewport={"width": 1440, "height": 900},
        reduced_motion="reduce"
    )
    rm_page = rm_context.new_page()
    rm_page.goto(f"{e2e_live_server}/")
    rm_page.wait_for_timeout(600)
    assert rm_page.locator("#signal-cursor-ring").count() == 0, "Signal cursor must NOT initialize under prefers-reduced-motion"
    rm_context.close()

    # 2. Touch device
    touch_context = e2e_browser.new_context(
        viewport={"width": 390, "height": 844},
        has_touch=True,
        is_mobile=True
    )
    touch_page = touch_context.new_page()
    touch_page.goto(f"{e2e_live_server}/")
    touch_page.wait_for_timeout(600)
    assert touch_page.locator("#signal-cursor-ring").count() == 0, "Signal cursor must NOT initialize on touch/coarse devices"
    touch_context.close()


def test_cursor_none_never_appears_anywhere(e2e_live_server, e2e_browser):
    """Strictly assert that cursor: none is never applied anywhere in the stylesheets or elements."""
    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()

    for path in ["/", "/about", "/login", "/dashboard", "/new"]:
        page.goto(f"{e2e_live_server}{path}")
        page.wait_for_timeout(300)
        has_cursor_none = page.evaluate("""
            () => {
                const all = document.querySelectorAll('*');
                for (const el of all) {
                    if (window.getComputedStyle(el).cursor === 'none') {
                        return true;
                    }
                }
                return false;
            }
        """)
        assert not has_cursor_none, f"cursor: none detected on {path}!"

    context.close()
