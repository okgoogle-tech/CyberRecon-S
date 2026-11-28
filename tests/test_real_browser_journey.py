"""
End-to-End Real Browser User Journey Test (Playwright, 1440px viewport):
Flow:
landing -> register -> /new prefilled -> launch assessment -> report -> download PDF -> history -> logout
Marked with @pytest.mark.e2e to run as part of the browser suite.
"""

import os
import time
import pytest

pytestmark = pytest.mark.e2e


def test_complete_real_browser_user_journey(e2e_live_server, e2e_browser, monkeypatch):
    """
    Executes a complete authenticated user journey in a real Chromium browser at 1440px.
    Uses local fixture server in lab mode (completely offline, no external internet needed).
    Must complete well under the 90-second threshold.
    """
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(
        viewport={"width": 1440, "height": 900},
        accept_downloads=True,
    )
    page = context.new_page()
    page.set_default_timeout(15000)

    try:
        # 1. Landing Page
        page.goto(f"{e2e_live_server}/", wait_until="domcontentloaded")
        page.wait_for_selector("#product-shot-window")
        assert "CyberRecon" in page.title()

        # 2. Register & Authenticate (unique credentials per run)
        uid = int(time.time() * 1000) % 10000000
        uname = f"user_{uid}"
        uemail = f"user_{uid}@example.com"
        upass = "SecurePassword123!"

        page.goto(f"{e2e_live_server}/register", wait_until="domcontentloaded")
        page.fill("#username", uname)
        page.fill("#email", uemail)
        page.fill("#password", upass)
        page.fill("#confirm_password", upass)
        page.click("button[type='submit']")

        # Verify registration confirmation banner
        page.wait_for_selector(".auth-success", timeout=5000)
        assert "Account created successfully" in page.locator(".auth-success").inner_text()

        # Log in with the newly registered credentials
        page.goto(f"{e2e_live_server}/login", wait_until="domcontentloaded")
        page.fill("#email", uemail)
        page.fill("#password", upass)
        page.click("button[type='submit']")

        # Redirects to /dashboard upon successful login
        page.wait_for_url("**/dashboard", timeout=8000)
        assert page.locator("#main-content").is_visible()

        # 3. /new prefilled with local fixture target
        target_url = f"{e2e_live_server}/"
        page.goto(f"{e2e_live_server}/new?target={target_url}", wait_until="domcontentloaded")
        page.wait_for_selector("#target")
        prefilled_val = page.input_value("#target")
        assert "127.0.0.1" in prefilled_val or "localhost" in prefilled_val

        # 4. Consent and Launch Assessment
        # Ensure checkbox is checked
        consent_cb = page.locator("#auth-consent-cb")
        if not consent_cb.is_checked():
            consent_cb.check()

        # Click launch button
        page.click("#btn-preflight-launch")

        # Either cockpit completion card appears or directly on report
        page.wait_for_selector("#theater-completion-card, #run-completion-card, #theater-btn-view-report, #btn-view-full-report, .report-page-shell, .report-layout", timeout=18000)

        # If on cockpit completion card, click view report button
        view_report_btn = page.locator("#theater-btn-view-report, #btn-view-full-report")
        if view_report_btn.is_visible():
            view_report_btn.click()
            page.wait_for_url("**/assessments/**", timeout=8000)

        # 5. Report Page (/assessments/<id>)
        page.wait_for_selector("#btn-download-primary", timeout=8000)
        assert page.locator(".posture-ring, .posture-ring-wrap, .score-ring-wrap").is_visible()
        assert page.locator("#btn-download-primary").is_visible()

        # 6. Download PDF
        with page.expect_download(timeout=10000) as download_info:
            page.click("#btn-download-primary")
        download = download_info.value

        suggested_filename = download.suggested_filename
        assert suggested_filename.startswith("cyberrecon-")
        assert suggested_filename.endswith(".pdf")

        # Verify downloaded binary content is valid PDF
        download_path = download.path()
        with open(download_path, "rb") as f:
            pdf_head = f.read(10)
        assert pdf_head.startswith(b"%PDF-1.4")
        assert os.path.getsize(download_path) > 500

        # Also verify dropdown caret opens options (JSON, CSV, HTML)
        page.click("#btn-download-dropdown-toggle")
        assert page.locator("#download-dropdown-menu").is_visible()
        page.keyboard.press("Escape")

        # 7. History View
        page.goto(f"{e2e_live_server}/history", wait_until="domcontentloaded")
        page.wait_for_selector(".history-table-row, table", timeout=8000)
        history_text = page.content()
        assert "127.0.0.1" in history_text or "localhost" in history_text or "example.com" in history_text

        # Verify row PDF download icon exists
        assert page.locator('a[href*="/export.pdf"]').count() >= 1

        # 8. Logout
        page.goto(f"{e2e_live_server}/logout", wait_until="domcontentloaded")
        # In logout page, submit post form
        logout_btn = page.locator("button[type='submit']")
        if logout_btn.is_visible():
            logout_btn.click()
            page.wait_for_url(f"{e2e_live_server}/", timeout=8000)

        # Confirms logged out: visiting /dashboard redirects to /login
        page.goto(f"{e2e_live_server}/dashboard", wait_until="domcontentloaded")
        assert "/login" in page.url

    finally:
        context.close()
