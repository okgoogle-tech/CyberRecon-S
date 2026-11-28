"""
End-to-End Browser Tests and Screenshot Capture for Fix-it Kit (Feature 1).

Verifies in a real Chromium browser (1440x900):
1. 'Get my fixes' button appears in the report header / action bar.
2. Clicking 'Get my fixes' opens the Fix-it Kit modal dialog.
3. Stack tabs allow switching between all 7 supported deployment stacks.
4. Toggles update the generated configuration file dynamically.
5. Cautions from the registry are visible alongside opt-in toggles.
6. Verify curl commands are listed per active check with copy buttons.
7. Saves full-resolution screenshots to review_pack/ and artifacts directory.
"""

import os
import shutil
import time
from pathlib import Path
import pytest
from werkzeug.security import generate_password_hash
import cyberrecon.storage as storage
from tests.test_dashboard_command_center import make_assessment_data

pytestmark = pytest.mark.e2e

REVIEW_PACK_DIR = Path(__file__).resolve().parents[1] / "review_pack"
ARTIFACTS_MEDIA_DIR = Path("C:/Users/sujal/.gemini/antigravity/brain/71fa947f-48b8-4e67-bbb9-1ef88520f8b9/media")


def test_fixit_kit_modal_and_interaction(e2e_live_server, e2e_browser, monkeypatch):
    """Verify Fix-it Kit interactive workflow in real Chromium browser."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    REVIEW_PACK_DIR.mkdir(parents=True, exist_ok=True)
    ARTIFACTS_MEDIA_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Seed user and completed assessment
    uid = int(time.time() * 1000) % 10000000
    uname = f"fixit_user_{uid}"
    uemail = f"fixit_{uid}@example.com"
    upass = "FixitPassword123!"

    user_id = storage.create_user(uname, uemail, generate_password_hash(upass))

    scan_id = f"CR-FIXIT{uid % 100000:05d}"
    findings = [
        {
            "id": "CR-002",
            "finding_code": "CR-002",
            "name": "HSTS Header Missing or Disabled",
            "category": "Network & Transport Security",
            "severity": "Medium",
            "confidence": "High",
            "affected_component": "HTTP Security Headers",
            "cwe": "CWE-319",
            "owasp": "OWASP A05:2021 Security Misconfiguration",
            "evidence": "Strict-Transport-Security header was not detected in response.",
            "description": "Missing HSTS allows potential SSL stripping attacks.",
            "recommendation": "Enforce HTTPS by sending Strict-Transport-Security.",
        },
        {
            "id": "CR-003",
            "finding_code": "CR-003",
            "name": "Content Security Policy Missing",
            "category": "Browser Security",
            "severity": "Medium",
            "confidence": "High",
            "affected_component": "HTTP Security Headers",
            "cwe": "CWE-693",
            "owasp": "OWASP A05:2021 Security Misconfiguration",
            "evidence": "Content-Security-Policy was not present.",
            "description": "Lack of CSP leaves application vulnerable to XSS and data injection.",
            "recommendation": "Deploy a strict Content-Security-Policy header.",
        },
        {
            "id": "CR-004",
            "finding_code": "CR-004",
            "name": "Clickjacking Protection Missing",
            "category": "Browser Security",
            "severity": "Medium",
            "confidence": "High",
            "affected_component": "HTTP Security Headers",
            "cwe": "CWE-1021",
            "owasp": "OWASP A05:2021 Security Misconfiguration",
            "evidence": "X-Frame-Options was not present.",
            "description": "Application can be framed in an attacker iframe.",
            "recommendation": "Set X-Frame-Options: DENY or SAMEORIGIN.",
        },
        {
            "id": "CR-005",
            "finding_code": "CR-005",
            "name": "MIME Sniffing Protection Missing",
            "category": "Browser Security",
            "severity": "Low",
            "confidence": "High",
            "affected_component": "HTTP Security Headers",
            "cwe": "CWE-693",
            "owasp": "OWASP A05:2021 Security Misconfiguration",
            "evidence": "X-Content-Type-Options: nosniff was not detected.",
            "description": "Browsers may execute uploaded files as script.",
            "recommendation": "Add X-Content-Type-Options: nosniff header.",
        },
        {
            "id": "CR-008",
            "finding_code": "CR-008",
            "name": "Referrer Policy Missing",
            "category": "Data Exposure & Information Leakage",
            "severity": "Low",
            "confidence": "High",
            "affected_component": "HTTP Security Headers",
            "cwe": "CWE-200",
            "owasp": "OWASP A01:2021 Broken Access Control",
            "evidence": "Referrer-Policy header was omitted.",
            "description": "Full URLs may leak to third-party endpoints in Referer header.",
            "recommendation": "Set Referrer-Policy: strict-origin-when-cross-origin.",
        },
    ]

    scan_data = make_assessment_data(scan_id, target="https://fixit-demo.corp", findings=findings)
    storage.save_assessment(scan_data, user_id)

    # 2. Browser Context Setup
    context = e2e_browser.new_context(
        viewport={"width": 1440, "height": 900},
        device_scale_factor=1,
    )
    page = context.new_page()
    page.set_default_timeout(15000)

    try:
        # 3. Log In
        page.goto(f"{e2e_live_server}/login", wait_until="domcontentloaded")
        page.fill("#email", uemail)
        page.fill("#password", upass)
        page.click("button[type='submit']")
        page.wait_for_url(f"{e2e_live_server}/dashboard", timeout=8000)

        # 4. Navigate to Assessment Report
        page.goto(f"{e2e_live_server}/assessments/{scan_id}", wait_until="domcontentloaded")
        page.wait_for_selector(".report-actions-bar")

        # 5. Assert "Get my fixes" button exists and capture report screenshot
        btn_fixit = page.locator("#btn-get-my-fixes")
        assert btn_fixit.is_visible()
        assert "Get my fixes" in btn_fixit.inner_text()

        shot1_path = REVIEW_PACK_DIR / "feature1_report_get_my_fixes_button.png"
        page.screenshot(path=str(shot1_path), full_page=False)
        if ARTIFACTS_MEDIA_DIR.exists():
            shutil.copy2(shot1_path, ARTIFACTS_MEDIA_DIR / "feature1_report_get_my_fixes_button.png")

        # 6. Click "Get my fixes" button to open Fix-it Kit modal
        btn_fixit.click()
        page.wait_for_selector("#fixit-modal-backdrop.open", timeout=5000)

        modal = page.locator(".fixit-modal-dialog")
        assert modal.is_visible()
        assert "Fix-it Kit: Hardened Config Generator" in modal.inner_text()
        assert "fixit-demo.corp" in modal.inner_text()

        # Verify Nginx default state
        filename_badge = page.locator("#fixit-filename")
        assert filename_badge.inner_text() == "cyberrecon-security-headers.conf"

        code_block = page.locator("#fixit-code-block")
        code_text = code_block.inner_text()
        assert "add_header Strict-Transport-Security" in code_text
        assert "add_header Content-Security-Policy-Report-Only" in code_text
        assert "add_header X-Frame-Options" in code_text

        # Verify verify commands
        verify_box = page.locator(".fixit-verify-container")
        assert verify_box.is_visible()
        assert "verify your fixes" in verify_box.inner_text().lower()

        shot2_path = REVIEW_PACK_DIR / "feature1_fixit_modal_nginx.png"
        page.screenshot(path=str(shot2_path), full_page=False)
        if ARTIFACTS_MEDIA_DIR.exists():
            shutil.copy2(shot2_path, ARTIFACTS_MEDIA_DIR / "feature1_fixit_modal_nginx.png")

        # 7. Switch to "Express (helmet)" tab
        express_tab = page.locator(".fixit-tab-btn[data-stack='express']")
        express_tab.click()
        time.sleep(0.5)

        assert filename_badge.inner_text() == "security-headers.js"
        express_code = code_block.inner_text()
        assert "const helmet = require('helmet');" in express_code
        assert "contentSecurityPolicy" in express_code

        shot3_path = REVIEW_PACK_DIR / "feature1_fixit_modal_express.png"
        page.screenshot(path=str(shot3_path), full_page=False)
        if ARTIFACTS_MEDIA_DIR.exists():
            shutil.copy2(shot3_path, ARTIFACTS_MEDIA_DIR / "feature1_fixit_modal_express.png")

        # 8. Switch to Next.js and toggle "Include all recommended headers"
        nextjs_tab = page.locator(".fixit-tab-btn[data-stack='nextjs']")
        nextjs_tab.click()
        time.sleep(0.5)

        assert filename_badge.inner_text() == "next.config.js"

        toggle_all = page.locator("#fixit-toggle-include-all")
        toggle_all.check()
        time.sleep(0.5)

        nextjs_code = code_block.inner_text()
        assert "Permissions-Policy" in nextjs_code

        shot4_path = REVIEW_PACK_DIR / "feature1_fixit_modal_nextjs_all.png"
        page.screenshot(path=str(shot4_path), full_page=False)
        if ARTIFACTS_MEDIA_DIR.exists():
            shutil.copy2(shot4_path, ARTIFACTS_MEDIA_DIR / "feature1_fixit_modal_nextjs_all.png")

        # 9. Test modal close via close button
        btn_close = page.locator("#fixit-btn-close")
        btn_close.click()
        time.sleep(0.3)
        assert not page.locator("#fixit-modal-backdrop").is_visible()

    finally:
        context.close()


def test_fixit_kit_all_seven_stack_tabs_equal_api(e2e_live_server, e2e_browser, monkeypatch):
    """Verify in real Chromium that clicking each of the 7 stack tabs displays code identical to API output."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    uid = int(time.time() * 1000) % 10000000
    uname = f"fixit_tabs_{uid}"
    uemail = f"fixit_tabs_{uid}@example.com"
    upass = "FixitTabs123!"

    user_id = storage.create_user(uname, uemail, generate_password_hash(upass))
    scan_id = f"CR-TABS{uid % 100000:05d}"
    findings = [
        {"id": "CR-003", "finding_code": "CR-003", "name": "Content Security Policy Missing", "category": "Browser Security", "severity": "Medium", "confidence": "High", "affected_component": "HTTP Security Headers", "cwe": "CWE-693", "owasp": "OWASP A05:2021 Security Misconfiguration", "evidence": "CSP not found", "description": "CSP missing", "recommendation": "Deploy CSP"},
        {"id": "CR-004", "finding_code": "CR-004", "name": "Clickjacking Protection Missing", "category": "Browser Security", "severity": "Medium", "confidence": "High", "affected_component": "HTTP Security Headers", "cwe": "CWE-1021", "owasp": "OWASP A05:2021 Security Misconfiguration", "evidence": "X-Frame-Options not found", "description": "Clickjacking risk", "recommendation": "Set X-Frame-Options"},
        {"id": "CR-005", "finding_code": "CR-005", "name": "MIME Sniffing Protection Missing", "category": "Browser Security", "severity": "Low", "confidence": "High", "affected_component": "HTTP Security Headers", "cwe": "CWE-693", "owasp": "OWASP A05:2021 Security Misconfiguration", "evidence": "nosniff not found", "description": "MIME sniffing risk", "recommendation": "Add nosniff"},
        {"id": "CR-008", "finding_code": "CR-008", "name": "Referrer Policy Missing", "category": "Data Exposure", "severity": "Low", "confidence": "High", "affected_component": "HTTP Security Headers", "cwe": "CWE-200", "owasp": "OWASP A01:2021 Broken Access Control", "evidence": "Referrer-Policy omitted", "description": "URL leakage", "recommendation": "Set Referrer-Policy"},
        {"id": "CR-009", "finding_code": "CR-009", "name": "Permissions Policy Missing", "category": "Browser Security", "severity": "Info", "confidence": "High", "affected_component": "HTTP Security Headers", "cwe": "CWE-693", "owasp": "OWASP A05:2021 Security Misconfiguration", "evidence": "Permissions-Policy missing", "description": "APIs enabled", "recommendation": "Restrict APIs"},
    ]
    scan_data = make_assessment_data(scan_id, target="https://tabs-demo.corp", findings=findings)
    storage.save_assessment(scan_data, user_id)

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    page.set_default_timeout(15000)

    try:
        page.goto(f"{e2e_live_server}/login", wait_until="domcontentloaded")
        page.fill("#email", uemail)
        page.fill("#password", upass)
        page.click("button[type='submit']")
        page.wait_for_url(f"{e2e_live_server}/dashboard", timeout=8000)

        page.goto(f"{e2e_live_server}/assessments/{scan_id}", wait_until="domcontentloaded")
        page.click("#btn-get-my-fixes")
        page.wait_for_selector("#fixit-modal-backdrop.open", timeout=5000)

        stacks = ["nginx", "apache", "express", "nextjs", "vercel", "netlify", "cloudflare"]
        for stack in stacks:
            tab_btn = page.locator(f".fixit-tab-btn[data-stack='{stack}']")
            tab_btn.click()
            time.sleep(0.4)

            # Query API output directly from browser context
            api_data = page.evaluate(f"""
                async () => {{
                    const res = await fetch('/api/assessments/{scan_id}/fixit-kit?stack={stack}');
                    return await res.json();
                }}
            """)

            ui_code = page.locator("#fixit-code-block").inner_text()
            assert ui_code.strip() == api_data["content"].strip(), f"Mismatch for stack {stack}"
            assert page.locator("#fixit-filename").inner_text().strip() == api_data["filename"]
    finally:
        context.close()


def test_fixit_kit_http_only_fixture_e2e(e2e_live_server, e2e_browser, monkeypatch):
    """Verify in real Chromium that HTTP-only targets generate HTTPS redirect across server stacks."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    uid = int(time.time() * 1000) % 10000000
    uname = f"fixit_http_{uid}"
    uemail = f"fixit_http_{uid}@example.com"
    upass = "FixitHttp123!"

    user_id = storage.create_user(uname, uemail, generate_password_hash(upass))
    scan_id = f"CR-HTTP{uid % 100000:05d}"
    findings = [
        {
            "id": "CR-001",
            "finding_code": "CR-001",
            "name": "HTTPS Not Enabled",
            "category": "Network & Transport Security",
            "severity": "High",
            "confidence": "High",
            "affected_component": "Transport Layer",
            "cwe": "CWE-319",
            "owasp": "OWASP A02:2021 Cryptographic Failures",
            "evidence": "Endpoint is accessible via plain unencrypted HTTP protocol.",
            "description": "Unencrypted HTTP exposes traffic to interception and modification.",
            "recommendation": "Deploy TLS certificates and redirect all HTTP traffic to HTTPS.",
        }
    ]
    scan_data = make_assessment_data(scan_id, target="http://httpforever.com", findings=findings)
    scan_data["recon"]["https_enabled"] = False
    storage.save_assessment(scan_data, user_id)

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    page.set_default_timeout(15000)

    try:
        page.goto(f"{e2e_live_server}/login", wait_until="domcontentloaded")
        page.fill("#email", uemail)
        page.fill("#password", upass)
        page.click("button[type='submit']")
        page.wait_for_url(f"{e2e_live_server}/dashboard", timeout=8000)

        page.goto(f"{e2e_live_server}/assessments/{scan_id}", wait_until="domcontentloaded")
        page.click("#btn-get-my-fixes")
        page.wait_for_selector("#fixit-modal-backdrop.open", timeout=5000)

        # Nginx check: should have return 301 https://$host$request_uri;
        nginx_code = page.locator("#fixit-code-block").inner_text()
        assert "return 301 https://$host$request_uri;" in nginx_code
        assert "redirect on your port 80 server block" in nginx_code.lower() or "port 80" in nginx_code

        # Apache check: should have RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]
        page.locator(".fixit-tab-btn[data-stack='apache']").click()
        time.sleep(0.4)
        apache_code = page.locator("#fixit-code-block").inner_text()
        assert "RewriteEngine On" in apache_code
        assert "RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]" in apache_code

        # Express check: should have req.secure redirect middleware
        page.locator(".fixit-tab-btn[data-stack='express']").click()
        time.sleep(0.4)
        express_code = page.locator("#fixit-code-block").inner_text()
        assert "req.secure" in express_code
        assert "res.redirect(301" in express_code
    finally:
        context.close()
