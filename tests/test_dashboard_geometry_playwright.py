import pytest
from werkzeug.security import generate_password_hash
import cyberrecon.storage as storage

@pytest.mark.e2e
def test_dashboard_geometry_and_popover(e2e_live_server, e2e_browser):
    """
    Playwright geometry tests:
    - 1440, 1024, 390 viewports
    - Severity tiles 2x2 grid do not overflow card
    - Title is 'Open findings by priority'
    - 'How this is calculated' popover opens on click, closes on Escape, anchored inside viewport
    """
    with storage.get_connection() as db:
        u = db.execute("SELECT id, email, password_hash FROM users WHERE id=2").fetchone()
        email = u["email"]
        orig_hash = u["password_hash"]
        db.execute("UPDATE users SET password_hash=? WHERE id=2", (generate_password_hash("Testpass123"),))
        db.commit()

    try:
        context = e2e_browser.new_context()
        page = context.new_page()

        page.goto(f"{e2e_live_server}/login")
        page.fill('input[name="email"]', email)
        page.fill('input[name="password"]', "Testpass123")
        page.click('button[type="submit"]')
        page.wait_for_load_state("networkidle")

        page.goto(f"{e2e_live_server}/dashboard")
        page.wait_for_load_state("networkidle")

        for label, w, h in [("1440", 1440, 900), ("1024", 1024, 768), ("390", 390, 844)]:
            page.set_viewport_size({"width": w, "height": h})
            page.wait_for_timeout(200)

            title_text = page.locator('.severity-proportion-card .chart-panel-title').inner_text().strip()
            assert title_text == "Open findings by priority"

            # Check overflow
            geom = page.evaluate('''() => {
                const el = document.querySelector('.severity-tiles-row');
                const card = document.querySelector('.severity-proportion-card');
                return {
                    overflow: el.scrollWidth > el.clientWidth || card.scrollWidth > card.clientWidth
                };
            }''')
            assert not geom["overflow"], f"Severity tiles overflowed at {label}px"

            # Popover test
            btn_calc = page.locator('#btn-calc-popover')
            pop_calc = page.locator('#calc-popover-content')
            btn_calc.click()
            page.wait_for_timeout(100)
            assert pop_calc.is_visible()

            box = pop_calc.bounding_box()
            assert box["x"] >= 0
            assert box["x"] + box["width"] <= w + 5

            page.keyboard.press("Escape")
            page.wait_for_timeout(100)
            assert not pop_calc.is_visible()

        context.close()
    finally:
        with storage.get_connection() as db:
            db.execute("UPDATE users SET password_hash=? WHERE id=2", (orig_hash,))
            db.commit()
