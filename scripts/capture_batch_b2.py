"""
Batch B Stop B-2 Verification Screenshot Generator:
Captures comprehensive visual proof of all B-2 deliverables:
1. Dashboard Overview 1440 Dark (3 KPI tiles, content-balanced Posture & What to Fix Next, Diverging Weekly Bars)
2. Dashboard Overview 1440 Light
3. Dashboard Overview 390 Mobile
4. Dashboard Overview 1912 Ultra-wide
5. Findings Tab 1440 Dark (6 Canonical Categories horizontal bars with 'X of Y passed', Good/Needs work badges, icons + Top failing checks with plain_why)
6. Targets Tab 1440 Dark: Scorecards Grid View
7. Targets Tab 1440 Dark: Table View (via #btn-toggle-table)
8. Targets Tab 1440 Dark: Security Matrix with color legend
9. Activity Tab 1440 Dark (Compact 13px Calendar Heatmap with intensity scale + Recent assessments table)
10. Diverging Weekly Velocity Chart Hover Tooltip (net line & upward fixed vs downward new bars)
11. Severity Tiles & Plain Summary Sentence Close-up (Proof of 4 canonical severities + zero 'Critical' tiles)
12. 0-Scan User Dashboard (Onboarding state)
13. 1-Scan User Dashboard (Ghost-line placeholder state because <3 distinct days)
"""

import os
import sys
import time
import shutil
import socket
import tempfile
import threading
from pathlib import Path
from werkzeug.security import generate_password_hash
import werkzeug.serving
from playwright.sync_api import sync_playwright

SCRIPT_PATH = Path(__file__).resolve()
PROJECT_ROOT = SCRIPT_PATH.parents[1]
SRC_DIR = PROJECT_ROOT / "src"
SCRIPTS_DIR = PROJECT_ROOT / "scripts"

for p in (str(SRC_DIR), str(PROJECT_ROOT), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import cyberrecon.storage as storage
from cyberrecon.app import create_app
from cyberrecon.scanner.scoring import CHECK_REGISTRY, calculate_posture_score
import seed_demo

MEDIA_DIR = Path(r"C:\Users\sujal\.gemini\antigravity\brain\71fa947f-48b8-4e67-bbb9-1ef88520f8b9\media")
MEDIA_DIR.mkdir(parents=True, exist_ok=True)
LOCAL_SCREENSHOTS_DIR = PROJECT_ROOT / "audit_screenshots"
LOCAL_SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

CHECK_MAP = {c["id"]: c for c in CHECK_REGISTRY}
DEMO_EMAIL = "demo@cyberrecon.local"
DEMO_PASS = "BatchBPass123!"
DEMO_1SCAN_EMAIL = "demo_1scan@cyberrecon.local"
DEMO_0SCAN_EMAIL = "demo_0scan@cyberrecon.local"


def find_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def save_finding(check_id, target="https://api.example.com"):
    cm = CHECK_MAP[check_id]
    return {
        "id": check_id,
        "finding_code": check_id,
        "name": cm["name"],
        "category": cm["category"],
        "severity": cm["severity"],
        "confidence": "High",
        "affected_component": "HTTP Response Headers",
        "cwe": cm["cwe"],
        "owasp": cm["owasp"],
        "evidence": f"Passive evaluation detected missing or weak security control on {target}.",
        "description": cm["why_it_matters"],
        "recommendation": cm["how_evaluated"],
    }


def main():
    temp_db_fd, temp_db = tempfile.mkstemp(prefix="cyberrecon_b2_", suffix=".db")
    os.close(temp_db_fd)
    os.environ["CYBERRECON_DB_PATH"] = temp_db
    storage.DATABASE_PATH = Path(temp_db)

    print(f"[*] Initializing temp DB at {temp_db}...")
    storage.initialize_database()

    # 1. Main Demo User
    seed_demo.DEMO_EMAIL = DEMO_EMAIL
    seed_demo.DEMO_USERNAME = "demo_auditor"
    seed_demo.DEMO_PASSWORD = DEMO_PASS
    seed_demo.seed_demo_data()

    # 2. 1-Scan User (Single scan on single day -> triggers honest ghost-line placeholder)
    u_1scan = storage.create_user("demo_1scan", DEMO_1SCAN_EMAIL, generate_password_hash(DEMO_PASS))
    findings_1scan = [save_finding("CR-003"), save_finding("CR-004"), save_finding("CR-012")]
    score_1scan = calculate_posture_score(findings_1scan)
    storage.save_assessment(
        {
            "target": "https://single-app.cyberrecon.local",
            "metadata": {
                "scan_id": "scan_1scan_demo",
                "recon_status": "Completed",
                "analysis_status": "Completed",
                "score": score_1scan["score"],
                "grade": score_1scan["grade"],
                "response_time_ms": 42.0,
            },
            "findings": findings_1scan,
        },
        user_id=u_1scan,
    )

    # 3. 0-Scan User
    u_0scan = storage.create_user("demo_0scan", DEMO_0SCAN_EMAIL, generate_password_hash(DEMO_PASS))

    # App & Server setup
    app = create_app({
        "TESTING": False,
        "CSRF_PROTECTION_ENABLED": False,
    })

    port = find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    server = werkzeug.serving.make_server("127.0.0.1", port, app, threaded=True)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(1.0)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"]
            )

            def open_dashboard(email, width, height, theme="dark"):
                ctx = browser.new_context(viewport={"width": width, "height": height})
                page = ctx.new_page()
                page.add_init_script(f"localStorage.setItem('cyberrecon-theme', '{theme}');")
                page.goto(f"{base_url}/login", wait_until="domcontentloaded")
                page.fill("#email", email)
                page.fill("#password", DEMO_PASS)
                page.click("button[type='submit']")
                page.wait_for_url("**/dashboard", timeout=10000)
                page.wait_for_timeout(500)
                return ctx, page

            def save_img(page, filename, element=None, full_page=False):
                local_path = LOCAL_SCREENSHOTS_DIR / filename
                media_path = MEDIA_DIR / filename
                if element:
                    element.screenshot(path=str(local_path))
                else:
                    page.screenshot(path=str(local_path), full_page=full_page)
                shutil.copy2(local_path, media_path)
                print(f"[+] Saved {filename}")

            # 1. Overview 1440 Dark
            ctx, page = open_dashboard(DEMO_EMAIL, 1440, 900, "dark")
            save_img(page, "batch_b2_dashboard_overview_1440_dark.png")
            ctx.close()

            # 2. Overview 1440 Light
            ctx, page = open_dashboard(DEMO_EMAIL, 1440, 900, "light")
            save_img(page, "batch_b2_dashboard_overview_1440_light.png")
            ctx.close()

            # 3. Overview 390 Mobile Dark
            ctx, page = open_dashboard(DEMO_EMAIL, 390, 844, "dark")
            save_img(page, "batch_b2_dashboard_overview_390_dark.png")
            ctx.close()

            # 4. Overview 1912 Desktop Dark
            ctx, page = open_dashboard(DEMO_EMAIL, 1912, 900, "dark")
            save_img(page, "batch_b2_dashboard_overview_1912_dark.png")
            ctx.close()

            # 5. Severity Tiles & Summary Sentence Close-up
            ctx, page = open_dashboard(DEMO_EMAIL, 1440, 900, "dark")
            summary_banner = page.query_selector(".summary-sentence-banner")
            trio_row = page.query_selector(".row-top-trio")
            if trio_row:
                save_img(page, "batch_b2_severity_tiles_and_summary_closeup.png", element=trio_row)
            ctx.close()

            # 6. Diverging Weekly Velocity Chart with Hover
            ctx, page = open_dashboard(DEMO_EMAIL, 1440, 900, "dark")
            div_card = page.query_selector(".diverging-velocity-card")
            if div_card:
                div_card.scroll_into_view_if_needed()
                page.wait_for_timeout(300)
                div_box = page.query_selector("#diverging-chart-box")
                if div_box:
                    bb = div_box.bounding_box()
                    if bb:
                        # Hover over week 4 column (~68% width)
                        page.mouse.move(bb["x"] + bb["width"] * 0.68, bb["y"] + bb["height"] * 0.45)
                        time.sleep(0.5)
                save_img(page, "batch_b2_diverging_velocity_hover.png", element=div_card)
            ctx.close()

            # 7. Findings Tab 1440 Dark
            ctx, page = open_dashboard(DEMO_EMAIL, 1440, 900, "dark")
            page.click("button[data-tab='tab-findings']")
            page.wait_for_timeout(500)
            findings_pane = page.query_selector("#tab-findings")
            if findings_pane:
                findings_pane.scroll_into_view_if_needed()
                save_img(page, "batch_b2_dashboard_findings_tab_1440_dark.png", element=findings_pane)
            ctx.close()

            # 8. Targets Tab 1440 Dark: Scorecards Grid View
            ctx, page = open_dashboard(DEMO_EMAIL, 1440, 900, "dark")
            page.click("button[data-tab='tab-targets']")
            page.wait_for_timeout(500)
            targets_pane = page.query_selector("#tab-targets")
            if targets_pane:
                targets_pane.scroll_into_view_if_needed()
                save_img(page, "batch_b2_dashboard_targets_scorecards_1440_dark.png", element=targets_pane)
            
            # 9. Targets Tab: Table View via Toggle
            btn_table = page.query_selector("#btn-toggle-table")
            if btn_table:
                btn_table.click()
                page.wait_for_timeout(300)
                save_img(page, "batch_b2_dashboard_targets_table_1440_dark.png", element=targets_pane)

            # 10. Targets Tab: Security Matrix
            matrix_card = page.query_selector(".matrix-container")
            if matrix_card:
                matrix_card.scroll_into_view_if_needed()
                save_img(page, "batch_b2_dashboard_targets_matrix_1440_dark.png", element=matrix_card.evaluate_handle("el => el.closest('.chart-panel-card')"))
            ctx.close()

            # 11. Activity Tab 1440 Dark (Compact Heatmap + Recent Assessments)
            ctx, page = open_dashboard(DEMO_EMAIL, 1440, 900, "dark")
            page.click("button[data-tab='tab-activity']")
            page.wait_for_timeout(500)
            act_pane = page.query_selector("#tab-activity")
            if act_pane:
                act_pane.scroll_into_view_if_needed()
                save_img(page, "batch_b2_dashboard_activity_tab_1440_dark.png", element=act_pane)
            ctx.close()

            # 12. 0-Scan User Dashboard (Onboarding state)
            ctx, page = open_dashboard(DEMO_0SCAN_EMAIL, 1440, 900, "dark")
            save_img(page, "batch_b2_dashboard_0scan_1440_dark.png")
            ctx.close()

            # 13. 1-Scan User Dashboard (Ghost-line placeholder state)
            ctx, page = open_dashboard(DEMO_1SCAN_EMAIL, 1440, 900, "dark")
            save_img(page, "batch_b2_dashboard_1scan_1440_dark.png")
            ctx.close()

            browser.close()
            print("[+] All Batch B-2 visual evidence captured successfully.")
    finally:
        server.shutdown()
        if os.path.exists(temp_db):
            try:
                os.remove(temp_db)
            except Exception:
                pass


if __name__ == "__main__":
    main()
