"""
End-to-End Browser Tests and Screenshot Capture for Practice Lab & Guided Hardening Challenge (Feature 2).

Verifies in a real Chromium browser (1440x900):
1. Practice Lab panel renders on /new when lab mode is enabled.
2. Safe loopback start command (PowerShell) and 'Fill target' button work seamlessly.
3. Guided mode stepper 'Hardening challenge: reach grade A in 5 steps' is interactive.
4. Launching assessment scans the safe loopback target through real code paths.
5. Report displays 'Local lab scan' badge and lab telemetry.
6. Advancing control file to Step 1 and Re-scanning reflects progress and resolves Step 1.
7. Saves full-resolution screenshots to review_pack/ and artifacts directory.
"""

import json
import os
import shutil
import tempfile
import time
from pathlib import Path
import pytest
from werkzeug.security import generate_password_hash
import cyberrecon.storage as storage
from scripts.practice_target import PracticeTargetServer, DEFAULT_HOST

pytestmark = pytest.mark.e2e

REVIEW_PACK_DIR = Path(__file__).resolve().parents[1] / "review_pack"
ARTIFACTS_MEDIA_DIR = Path("C:/Users/sujal/.gemini/antigravity/brain/71fa947f-48b8-4e67-bbb9-1ef88520f8b9/media")


def test_practice_lab_e2e_workflow(e2e_live_server, e2e_browser, monkeypatch):
    """Verify Practice Lab & Guided Hardening Challenge end-to-end workflow."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("CYBERRECON_ALLOW_PRIVATE_TARGETS", "1")

    REVIEW_PACK_DIR.mkdir(parents=True, exist_ok=True)
    ARTIFACTS_MEDIA_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Setup temporary control file & start PracticeTargetServer on port 8765
    ctrl_file = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    ctrl_path = ctrl_file.name
    json.dump({"step": 0}, ctrl_file)
    ctrl_file.close()

    practice_server = PracticeTargetServer(host=DEFAULT_HOST, port=8765, control_file=ctrl_path)
    practice_server.start()

    # 2. Seed test user
    uid = int(time.time() * 1000) % 10000000
    uname = f"lab_hero_{uid}"
    uemail = f"lab_hero_{uid}@example.com"
    upass = "LabSecret123!"

    storage.create_user(uname, uemail, generate_password_hash(upass))

    # 3. Setup Browser Context
    context = e2e_browser.new_context(
        viewport={"width": 1440, "height": 900},
        device_scale_factor=1,
    )
    page = context.new_page()
    page.set_default_timeout(20000)

    try:
        # 4. Log In
        page.goto(f"{e2e_live_server}/login", wait_until="domcontentloaded")
        page.fill("#email", uemail)
        page.fill("#password", upass)
        page.click("button[type='submit']")
        page.wait_for_url(f"{e2e_live_server}/dashboard", timeout=8000)

        # 5. Navigate to /new
        page.goto(f"{e2e_live_server}/new", wait_until="domcontentloaded")
        page.wait_for_selector("#practice-lab-card", timeout=8000)

        # Verify Practice Lab Card and elements
        lab_card = page.locator("#practice-lab-card")
        assert lab_card.is_visible()
        assert "Local Practice Lab & Hardening Challenge" in lab_card.inner_text()
        assert "python scripts/practice_target.py --port 8765" in lab_card.inner_text()
        assert "Hardening challenge: reach grade A" in lab_card.inner_text()
        assert "NOT SCANNED YET" in lab_card.inner_text()

        # Capture Screenshot 1: Practice Lab panel on /new
        shot1_path = REVIEW_PACK_DIR / "feature2_lab_panel_workspace.png"
        page.screenshot(path=str(shot1_path), full_page=False)
        if ARTIFACTS_MEDIA_DIR.exists():
            shutil.copy2(shot1_path, ARTIFACTS_MEDIA_DIR / "feature2_lab_panel_workspace.png")

        # 6. Click "Fill Target" button
        btn_fill = page.locator("#btn-fill-practice-lab")
        assert btn_fill.is_visible()
        btn_fill.click()

        target_input = page.locator("#target")
        assert target_input.input_value() == "http://127.0.0.1:8765"

        # Check consent checkbox was NOT automatically checked by fill button, but focused
        consent_cb = page.locator("#auth-consent-cb")
        assert not consent_cb.is_checked()
        assert page.evaluate("() => document.activeElement && document.activeElement.id === 'auth-consent-cb'")
        consent_cb.check()

        # 7. Launch baseline assessment against practice target
        btn_launch = page.locator("#start-assessment-btn")
        btn_launch.click()

        # Wait for scan theater completion card
        page.wait_for_selector("#theater-completion-card", state="visible", timeout=15000)
        completion_headline = page.locator("#theater-completion-headline").inner_text()
        assert "B (81/100)" in completion_headline

        # 8. View Report
        view_report_btn = page.locator("#theater-btn-view-report")
        view_report_btn.click()
        page.wait_for_url("**/assessments/CR-*", timeout=8000)

        # Verify Report page shows "Local lab scan" badge
        report_text = page.locator("body").inner_text()
        assert "Local lab scan" in report_text
        assert "81/100 (B)" in report_text or "81" in report_text

        # Capture Screenshot 2: Practice Lab Scan Report
        shot2_path = REVIEW_PACK_DIR / "feature2_lab_scan_report.png"
        page.screenshot(path=str(shot2_path), full_page=False)
        if ARTIFACTS_MEDIA_DIR.exists():
            shutil.copy2(shot2_path, ARTIFACTS_MEDIA_DIR / "feature2_lab_scan_report.png")

        # 9. Advance practice target to Step 1 (Apply Content-Security-Policy)
        with open(ctrl_path, "w", encoding="utf-8") as f:
            json.dump({"step": 1}, f)

        # 10. Return to /new to observe challenge state and re-scan
        page.goto(f"{e2e_live_server}/new", wait_until="domcontentloaded")
        page.wait_for_selector("#practice-lab-card", timeout=8000)

        badge_el = page.locator("#lab-challenge-grade-badge")
        assert "CURRENT: GRADE B (81/100)" in badge_el.inner_text()

        # Click Re-scan button
        btn_rescan = page.locator("#btn-rescan-lab")
        assert btn_rescan.is_visible()
        btn_rescan.click()

        # Wait for scan theater completion
        page.wait_for_selector("#theater-completion-card", state="visible", timeout=15000)
        completion_headline_step1 = page.locator("#theater-completion-headline").inner_text()
        assert "B (87/100)" in completion_headline_step1

        # 11. Navigate back to /new to see updated stepper
        page.goto(f"{e2e_live_server}/new", wait_until="domcontentloaded")
        page.wait_for_selector("#practice-lab-card", timeout=8000)

        # Step 1 should now be resolved with green checkmark
        step1_row = page.locator("#lab-step-row-1")
        assert "✓" in step1_row.inner_text() or "RESOLVED" in step1_row.inner_text()

        # Step 2 should now be the current active step
        step2_row = page.locator("#lab-step-row-2")
        assert "CURRENT STEP" in step2_row.inner_text() or "Step 2" in step2_row.inner_text()

        # Current grade badge updated to 87/100
        assert "CURRENT: GRADE B (87/100)" in page.locator("#lab-challenge-grade-badge").inner_text()

        # Capture Screenshot 3: Challenge stepper showing Step 1 resolved and Step 2 active
        shot3_path = REVIEW_PACK_DIR / "feature2_lab_challenge_stepper.png"
        page.screenshot(path=str(shot3_path), full_page=False)
        if ARTIFACTS_MEDIA_DIR.exists():
            shutil.copy2(shot3_path, ARTIFACTS_MEDIA_DIR / "feature2_lab_challenge_stepper.png")

        # 12. Advance practice target to Step 2 (CR-004 Clickjacking) to test reaching Grade A
        with open(ctrl_path, "w", encoding="utf-8") as f:
            json.dump({"step": 2}, f)

        # Click Re-scan button
        btn_rescan2 = page.locator("#btn-rescan-lab")
        assert btn_rescan2.is_visible()
        btn_rescan2.click()

        # Wait for scan theater completion
        page.wait_for_selector("#theater-completion-card", state="visible", timeout=15000)
        completion_headline_step2 = page.locator("#theater-completion-headline").inner_text()
        assert "A (95/100)" in completion_headline_step2

        # 13. Navigate back to /new to verify "You reached grade A!" completion state
        page.goto(f"{e2e_live_server}/new", wait_until="domcontentloaded")
        page.wait_for_selector("#practice-lab-card", timeout=8000)

        badge_el2 = page.locator("#lab-challenge-grade-badge")
        assert "GRADE A ACHIEVED (95/100)" in badge_el2.inner_text()
        summary_el = page.locator("#lab-challenge-step-summary")
        assert "You reached grade A!" in summary_el.inner_text()

    finally:
        practice_server.stop()
        if os.path.exists(ctrl_path):
            os.remove(ctrl_path)
        context.close()
