"""
Automated App Shell and Chrome Integrity Test Suite.
Verifies that EVERY route in the application in BOTH logged-in and logged-out states
(for public routes) and logged-in states (for authenticated routes) at 1440, 1024, and 390 viewports:
  (a) .skip-to-content is not visible on load (is off-screen / clipped) and only becomes visible when focused.
  (b) #user-dropdown-menu, #mobile-nav-drawer, and #cmd-palette-modal are not visible on load (hidden by default).
  (c) Header items are on ONE single row at 1024 and 1440 with no overlapping bounding boxes, and header does not overlap #main-content.
  (d) No header text element is under 12px.
"""

import time
import pytest

pytestmark = pytest.mark.e2e

PUBLIC_ROUTES = ["/", "/about", "/privacy", "/terms", "/login", "/register"]
AUTHENTICATED_ROUTES = ["/dashboard", "/new", "/history", "/compare", "/targets", "/settings"]
VIEWPORTS = [
    {"name": "desktop_1440", "width": 1440, "height": 900},
    {"name": "tablet_1024", "width": 1024, "height": 768},
    {"name": "mobile_390", "width": 390, "height": 844},
]


def assert_shell_integrity_on_page(page, route_name, viewport):
    """
    Executes standard app shell integrity checks on the active page.
    """
    # 1. Skip to Content Link: Hidden / off-screen on load, visible when focused
    is_skip_hidden = page.evaluate("""() => {
        const el = document.querySelector('.skip-to-content');
        if (!el) return true;
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        return rect.top < 0 || rect.bottom <= 0 || rect.width <= 1 || rect.height <= 1 ||
               style.clip === 'rect(0px, 0px, 0px, 0px)' || style.clipPath === 'inset(50%)';
    }""")
    assert is_skip_hidden, f"[{route_name} @ {viewport['name']}] .skip-to-content must be off-screen/clipped on load"

    # Focus skip link and verify it moves into view
    has_skip = page.locator(".skip-to-content").count() > 0
    if has_skip:
        page.focus(".skip-to-content")
        page.wait_for_function("""() => {
            const el = document.querySelector('.skip-to-content');
            if (!el) return false;
            const rect = el.getBoundingClientRect();
            return rect.top >= 0 && rect.bottom > 0 && rect.width > 20 && rect.height >= 20;
        }""", timeout=2000)
        # Blur to restore default state
        page.evaluate("document.querySelector('.skip-to-content').blur()")

    # 2. Hidden-by-default chrome containers
    for selector, name in [
        ("#user-dropdown-menu", "User dropdown menu"),
        ("#mobile-nav-drawer", "Mobile nav drawer"),
        ("#cmd-palette-modal", "Command palette modal"),
    ]:
        loc = page.locator(selector)
        if loc.count() > 0:
            assert not loc.is_visible(), f"[{route_name} @ {viewport['name']}] {name} ({selector}) must NOT be visible on initial load"

    # 3. Single-row navbar and no overlap with #main-content at >= 1024px
    header = page.locator("header.navbar")
    assert header.count() > 0, f"[{route_name} @ {viewport['name']}] header.navbar must exist"
    h_box = header.bounding_box()
    assert h_box is not None, f"[{route_name} @ {viewport['name']}] header.navbar must have a bounding box"
    assert h_box["height"] <= 66, f"[{route_name} @ {viewport['name']}] header.navbar height must be ~64px, got {h_box['height']}px"

    main_el = page.locator("#main-content")
    if main_el.count() > 0:
        m_box = main_el.bounding_box()
        if m_box is not None and m_box["height"] > 0:
            assert m_box["y"] >= h_box["y"] + h_box["height"] - 2, (
                f"[{route_name} @ {viewport['name']}] header.navbar (bottom: {h_box['y'] + h_box['height']}) "
                f"overlaps #main-content (top: {m_box['y']})"
            )

    if viewport["width"] >= 1024:
        row_check = page.evaluate("""() => {
            const header = document.querySelector('header.navbar');
            if (!header) return { singleRow: true, overlaps: [] };
            const navActions = header.querySelector('.nav-actions');
            if (!navActions || window.getComputedStyle(navActions).display === 'none') {
                return { singleRow: true, overlaps: [] };
            }
            const items = Array.from(header.querySelectorAll(
                '.brand, .nav-links-group > a, #cmd-palette-btn, .nav-cta-btn, #theme-toggle, #avatar-btn, .nav-login-btn, .nav-register-btn'
            )).filter(el => {
                const rect = el.getBoundingClientRect();
                const style = window.getComputedStyle(el);
                return rect.width > 0 && rect.height > 0 && style.display !== 'none' && style.visibility !== 'hidden';
            });

            if (items.length < 2) return { singleRow: true, overlaps: [] };

            const yCenters = items.map(el => {
                const r = el.getBoundingClientRect();
                return r.top + r.height / 2;
            });
            const minY = Math.min(...yCenters);
            const maxY = Math.max(...yCenters);
            const singleRow = (maxY - minY) <= 12;

            const overlaps = [];
            for (let i = 0; i < items.length; i++) {
                const r1 = items[i].getBoundingClientRect();
                for (let j = i + 1; j < items.length; j++) {
                    const r2 = items[j].getBoundingClientRect();
                    const hOverlap = !(r1.right <= r2.left + 2 || r2.right <= r1.left + 2);
                    const vOverlap = !(r1.bottom <= r2.top + 2 || r2.bottom <= r1.top + 2);
                    if (hOverlap && vOverlap) {
                        overlaps.push({
                            el1: items[i].className || items[i].tagName,
                            el2: items[j].className || items[j].tagName,
                        });
                    }
                }
            }
            return { singleRow, diff: maxY - minY, overlaps };
        }""")
        assert row_check["singleRow"], (
            f"[{route_name} @ {viewport['name']}] Navbar controls wrapped onto multiple rows: vertical center delta = {row_check.get('diff')}px"
        )
        assert len(row_check["overlaps"]) == 0, (
            f"[{route_name} @ {viewport['name']}] Nav items have overlapping bounding boxes: {row_check['overlaps']}"
        )

    # 4. Font size audit in header: No text element under 12px
    under_12 = page.evaluate("""() => {
        const header = document.querySelector('header.navbar');
        if (!header) return [];
        const under = [];
        const walker = document.createTreeWalker(header, NodeFilter.SHOW_ELEMENT);
        while (walker.nextNode()) {
            const el = walker.currentNode;
            const style = window.getComputedStyle(el);
            if (style.display === 'none' || style.visibility === 'hidden') continue;
            const hasText = Array.from(el.childNodes).some(n => n.nodeType === Node.TEXT_NODE && n.textContent.trim().length > 0);
            if (hasText) {
                const fs = parseFloat(style.fontSize);
                if (fs < 11.9) {
                    under.push({
                        tag: el.tagName,
                        cls: el.className,
                        text: el.textContent.trim().substring(0, 30),
                        fontSize: fs
                    });
                }
            }
        }
        return under;
    }""")
    assert len(under_12) == 0, f"[{route_name} @ {viewport['name']}] Found header text under 12px: {under_12}"


def test_public_routes_unauthenticated_app_shell_integrity(e2e_live_server, e2e_browser):
    """
    Test all public routes in the unauthenticated (logged-out) state across all viewports.
    """
    for vp in VIEWPORTS:
        context = e2e_browser.new_context(viewport={"width": vp["width"], "height": vp["height"]})
        page = context.new_page()
        for route in PUBLIC_ROUTES:
            page.goto(f"{e2e_live_server}{route}", wait_until="domcontentloaded")
            assert_shell_integrity_on_page(page, f"LoggedOut:{route}", vp)
        context.close()


def test_public_and_authenticated_routes_logged_in_app_shell_integrity(e2e_live_server, e2e_browser):
    """
    Test public routes (including landing /) and authenticated routes in the logged-in state across all viewports.
    """
    for vp in VIEWPORTS:
        context = e2e_browser.new_context(viewport={"width": vp["width"], "height": vp["height"]})
        page = context.new_page()

        # 1. Register & login to establish authenticated session
        uid = int(time.time() * 1000) % 10000000 + vp["width"]
        uname = f"shell_{uid}"
        uemail = f"shell_{uid}@example.com"
        upass = "SecurePass123!"

        page.goto(f"{e2e_live_server}/register", wait_until="domcontentloaded")
        page.fill("#username", uname)
        page.fill("#email", uemail)
        page.fill("#password", upass)
        page.fill("#confirm_password", upass)
        page.click("button[type='submit']")
        page.wait_for_selector(".auth-success", timeout=6000)

        page.goto(f"{e2e_live_server}/login", wait_until="domcontentloaded")
        page.fill("#email", uemail)
        page.fill("#password", upass)
        page.click("button[type='submit']")
        page.wait_for_url("**/dashboard", timeout=8000)

        # 2. Public routes in authenticated state (Landing /, /about, /privacy, /terms)
        for route in ["/", "/about", "/privacy", "/terms"]:
            page.goto(f"{e2e_live_server}{route}", wait_until="domcontentloaded")
            assert_shell_integrity_on_page(page, f"LoggedIn:{route}", vp)

        # 3. Authenticated routes
        for route in ["/dashboard", "/new", "/history", "/compare", "/targets", "/settings"]:
            page.goto(f"{e2e_live_server}{route}", wait_until="domcontentloaded")
            assert_shell_integrity_on_page(page, f"LoggedIn:{route}", vp)

        context.close()


def test_user_menu_interactive_toggle(e2e_live_server, e2e_browser):
    """
    Verify that clicking #avatar-btn opens #user-dropdown-menu and clicking outside closes it.
    """
    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()

    uid = int(time.time() * 1000) % 10000000 + 999
    uname = f"menu_{uid}"
    uemail = f"menu_{uid}@example.com"
    upass = "SecurePass123!"

    page.goto(f"{e2e_live_server}/register", wait_until="domcontentloaded")
    page.fill("#username", uname)
    page.fill("#email", uemail)
    page.fill("#password", upass)
    page.fill("#confirm_password", upass)
    page.click("button[type='submit']")
    page.wait_for_selector(".auth-success", timeout=6000)

    page.goto(f"{e2e_live_server}/login", wait_until="domcontentloaded")
    page.fill("#email", uemail)
    page.fill("#password", upass)
    page.click("button[type='submit']")
    page.wait_for_url("**/dashboard", timeout=8000)

    # Go to landing page / while logged in
    page.goto(f"{e2e_live_server}/", wait_until="domcontentloaded")

    avatar_btn = page.locator("#avatar-btn")
    dropdown = page.locator("#user-dropdown-menu")

    # Initially hidden
    assert not dropdown.is_visible()
    assert avatar_btn.get_attribute("aria-expanded") == "false"

    # Click avatar to open
    avatar_btn.click()
    assert dropdown.is_visible()
    assert avatar_btn.get_attribute("aria-expanded") == "true"

    # Click outside to close
    page.click("body", position={"x": 100, "y": 300})
    assert not dropdown.is_visible()
    assert avatar_btn.get_attribute("aria-expanded") == "false"

    context.close()
