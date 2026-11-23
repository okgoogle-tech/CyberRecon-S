"""
Batch B Stop B-1 Verification Screenshot Generator:
Captures the dashboard Overview across viewports and states:
1. 1440 dark (seeded 30d)
2. 1440 light (seeded 30d)
3. 390 dark (seeded 30d)
4. 1912 dark (seeded 30d)
5. 1440 dark (1-scan state)
6. 1440 dark (0-scan state)
7. Trend chart hover crosshair & tooltip
8. Trend chart per-target toggle active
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
    temp_db_fd, temp_db = tempfile.mkstemp(prefix="cyberrecon_b1_", suffix=".db")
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

    # 2. 1-Scan User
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

            def login_and_capture(email, width, height, theme, filename, hover_chart=False, toggle_target=False):
                ctx = browser.new_context(viewport={"width": width, "height": height})
                page = ctx.new_page()
                page.add_init_script(f"localStorage.setItem('cyberrecon-theme', '{theme}');")

                page.goto(f"{base_url}/login", wait_until="domcontentloaded")
                page.fill("#email", email)
                page.fill("#password", DEMO_PASS)
                page.click("button[type='submit']")
                page.wait_for_url("**/dashboard", timeout=10000)
                page.wait_for_timeout(600)

                chart_card = page.query_selector("#trend-chart-card")

                if toggle_target and chart_card:
                    chart_card.scroll_into_view_if_needed()
                    page.wait_for_timeout(400)
                    # Click first specific target toggle pill
                    pills = page.query_selector_all(".chart-toggle-pill[data-target]")
                    for pill in pills:
                        tgt = pill.get_attribute("data-target")
                        if tgt and tgt != "aggregate":
                            pill.click()
                            time.sleep(0.5)
                            break

                if hover_chart and chart_card:
                    chart_card.scroll_into_view_if_needed()
                    page.wait_for_timeout(400)
                    box = page.query_selector("#area-chart-box")
                    if box:
                        bb = box.bounding_box()
                        if bb:
                            # Move mouse to ~65% across the chart
                            page.mouse.move(bb["x"] + bb["width"] * 0.65, bb["y"] + bb["height"] * 0.5)
                            time.sleep(0.6)

                local_path = LOCAL_SCREENSHOTS_DIR / filename
                media_path = MEDIA_DIR / filename

                if (hover_chart or toggle_target) and chart_card:
                    chart_card.screenshot(path=str(local_path))
                else:
                    page.screenshot(path=str(local_path), full_page=False)

                shutil.copy2(local_path, media_path)
                print(f"[+] Saved {filename} ({width}x{height}, theme={theme})")
                ctx.close()

            # 1. Dashboard 1440 Dark Seeded Overview
            login_and_capture(DEMO_EMAIL, 1440, 900, "dark", "batch_b1_dashboard_1440_dark_seeded.png")

            # 2. Dashboard 1440 Light Seeded Overview
            login_and_capture(DEMO_EMAIL, 1440, 900, "light", "batch_b1_dashboard_1440_light_seeded.png")

            # 3. Dashboard 390 Dark Seeded Mobile
            login_and_capture(DEMO_EMAIL, 390, 844, "dark", "batch_b1_dashboard_390_dark_seeded.png")

            # 4. Dashboard 1912 Dark Seeded Ultra-wide
            login_and_capture(DEMO_EMAIL, 1912, 900, "dark", "batch_b1_dashboard_1912_dark_seeded.png")

            # 5. Dashboard 1440 Dark 1-Scan State
            login_and_capture(DEMO_1SCAN_EMAIL, 1440, 900, "dark", "batch_b1_dashboard_1440_dark_1scan.png")

            # 6. Dashboard 1440 Dark 0-Scan State
            login_and_capture(DEMO_0SCAN_EMAIL, 1440, 900, "dark", "batch_b1_dashboard_1440_dark_0scan.png")

            # 7. Trend Chart Hover Crosshair & Tooltip
            login_and_capture(DEMO_EMAIL, 1440, 900, "dark", "batch_b1_trend_chart_hover_tooltip.png", hover_chart=True)

            # 8. Trend Chart Per-Target Toggle
            login_and_capture(DEMO_EMAIL, 1440, 900, "dark", "batch_b1_trend_chart_target_toggle.png", toggle_target=True)

            browser.close()
    finally:
        server.shutdown()
        if os.path.exists(temp_db):
            try:
                os.remove(temp_db)
            except Exception:
                pass


if __name__ == "__main__":
    main()
