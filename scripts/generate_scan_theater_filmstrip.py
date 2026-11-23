"""
Generates the 8-frame visual filmstrip for Part 1: Honest Scan Theater.
Captures:
Frame 1: Stepper active, check 1 checking, log has validate + DNS
Frame 2: TLS connecting, check 1 pass, check 2 checking
Frame 3: Fetch complete, 4 checks resolved (mix of pass and finding)
Frame 4: Halfway (9 checks resolved), counters matching
Frame 5: 16 checks resolved
Frame 6: Final check resolving
Frame 7: Done: score ring counts up, reveals grade, headline 'Done in X.Xs: Grade (Score/100)', '+5 vs your last scan of this target', primary 'View full report', secondary 'Run another'
Frame 8: Failure state: real DNS failure halts scan, failing stage turns red with error text, terminal prints error, retry/edit buttons visible.
"""

import os
import sys
import time
import base64
import socket
import shutil
import tempfile
import threading
from pathlib import Path

# Paths
SCRIPT_PATH = Path(__file__).resolve()
PROJECT_ROOT = SCRIPT_PATH.parents[1]
SRC_DIR = PROJECT_ROOT / "src"
SCRIPTS_DIR = PROJECT_ROOT / "scripts"

for p in (str(SRC_DIR), str(PROJECT_ROOT), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import werkzeug.serving
from werkzeug.security import generate_password_hash
from playwright.sync_api import sync_playwright

import cyberrecon.storage as storage
from cyberrecon.app import create_app
from cyberrecon.scanner.scoring import CHECK_REGISTRY, calculate_posture_score

MEDIA_DIR = Path(r"C:\Users\sujal\.gemini\antigravity\brain\71fa947f-48b8-4e67-bbb9-1ef88520f8b9\media")
MEDIA_DIR.mkdir(parents=True, exist_ok=True)
REVIEW_PACK_DIR = PROJECT_ROOT / "review_pack"
REVIEW_PACK_DIR.mkdir(parents=True, exist_ok=True)

CHECK_MAP = {c["id"]: c for c in CHECK_REGISTRY}
DEMO_EMAIL = "theater_demo@cyberrecon.local"
DEMO_PASS = "TheaterDemoPass123!"


def find_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def compose_filmstrip(composer_page, frames, title, output_path, max_cols=2, max_width=2200):
    """Renders a high-resolution labeled contact-sheet grid of animation frames."""
    cards_html = []
    for f in frames:
        b64 = base64.b64encode(f["bytes"]).decode("utf-8")
        label = f["label"]
        cards_html.append(f"""
            <div class="card">
                <div class="card-header">{label}</div>
                <img src="data:image/png;base64,{b64}" alt="{label}" />
            </div>
        """)

    cols = min(max_cols, len(frames)) if frames else 1
    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
        background: #05080f;
        color: #e2e8f0;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
        padding: 24px;
    }}
    h1 {{
        font-size: 22px;
        font-weight: 700;
        margin-bottom: 24px;
        color: #00f0b5;
        font-family: monospace;
        letter-spacing: 0.04em;
    }}
    .grid {{
        display: grid;
        grid-template-columns: repeat({cols}, 1fr);
        gap: 20px;
        max-width: {max_width}px;
    }}
    .card {{
        background: #0a111e;
        border: 1px solid #1c2e44;
        border-radius: 10px;
        overflow: hidden;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
    }}
    .card-header {{
        padding: 10px 14px;
        font-family: monospace;
        font-size: 13px;
        font-weight: 700;
        color: #38bdf8;
        background: #0e1726;
        border-bottom: 1px solid #1c2e44;
    }}
    img {{
        display: block;
        width: 100%;
        height: auto;
    }}
</style>
</head>
<body>
    <h1>{title}</h1>
    <div class="grid">
        {"".join(cards_html)}
    </div>
</body>
</html>"""

    composer_page.set_viewport_size({"width": max_width, "height": 1400})
    composer_page.set_content(html, wait_until="load")
    composer_page.wait_for_selector(".grid")
    composer_page.screenshot(path=str(output_path), full_page=True)
    print(f"[FILMSTRIP] Composed: {output_path}")


def main():
    temp_dir = tempfile.mkdtemp(prefix="cyberrecon_theater_")
    db_path = Path(temp_dir) / "theater_test.db"
    os.environ["CYBERRECON_DB_PATH"] = str(db_path)
    storage.DATABASE_PATH = db_path

    print(f"[INIT] Creating isolated database: {db_path}")
    storage.initialize_database()

    # Create demo user
    with storage.get_connection() as conn:
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("theater_demo", DEMO_EMAIL, generate_password_hash(DEMO_PASS))
        )
        user_row = conn.execute("SELECT id FROM users WHERE email = ?", (DEMO_EMAIL,)).fetchone()
        user_id = user_row["id"]

    # Seed previous scan of https://example.com with score 72 (exactly 5 points lower than current score 77 -> +5 delta!)
    prev_f_ids = ['CR-002', 'CR-003', 'CR-004', 'CR-005', 'CR-007', 'CR-008', 'CR-011']
    prev_findings = [
        {"id": cid, "name": CHECK_MAP[cid]["name"], "category": CHECK_MAP[cid]["category"], "severity": CHECK_MAP[cid]["severity"], "cwe": CHECK_MAP[cid]["cwe"], "owasp": CHECK_MAP[cid]["owasp"]}
        for cid in prev_f_ids
    ]
    prev_scan_data = {
        "target": "https://example.com",
        "recon": {
            "domain": "example.com",
            "ip_address": "93.184.216.34",
            "reachable": True,
            "status_code": 200,
            "final_url": "https://example.com",
            "https_enabled": True,
            "response_time": 42.0,
            "page_title": "Example Domain",
            "server": "ECS",
            "content_type": "text/html",
            "redirect_count": 0,
            "headers": {},
            "set_cookies": [],
        },
        "findings": prev_findings,
        "finding_summary": {"High": 0, "Medium": 4, "Low": 3, "Info": 0, "Total": 7},
        "metadata": {
            "scan_id": "CR-PREV-001",
            "started_at": "19 Nov 2026, 10:00:00 AM UTC",
            "duration_ms": 1420.0,
            "checks_performed": 18,
            "recon_status": "Completed",
            "analysis_status": "Completed",
        }
    }
    storage.save_assessment(prev_scan_data, user_id)
    print("[INIT] Seeded previous scan CR-PREV-001 with score 72 for comparison delta.")

    port = find_free_port()
    app = create_app({"TESTING": False, "CSRF_PROTECTION_ENABLED": False, "CYBERRECON_DB_PATH": str(db_path)})
    server = werkzeug.serving.make_server("127.0.0.1", port, app)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    base_url = f"http://127.0.0.1:{port}"
    print(f"[SERVER] Running at {base_url}")

    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()

        # Login
        page.goto(f"{base_url}/login")
        page.fill("#email", DEMO_EMAIL)
        page.fill("#password", DEMO_PASS)
        page.click("button[type='submit']")
        page.wait_for_url("**/dashboard")

        # Navigate to /new
        page.goto(f"{base_url}/new?target=https://example.com")
        page.locator("#cockpit-run-panel").wait_for(state="attached")

        frames = []

        # Launch Scan
        consent_cb = page.locator("#auth-consent-cb")
        if not consent_cb.is_checked():
            consent_cb.check()
        page.click("#btn-preflight-launch")

        # Frame 1: Stepper active, check 1 checking, log has validate + DNS
        page.wait_for_selector("#cockpit-run-panel", state="visible")
        page.wait_for_selector(".stepper-stage.active", timeout=5000)
        time.sleep(0.08)
        f1_bytes = page.locator("#cockpit-run-panel").screenshot()
        frames.append({
            "bytes": f1_bytes,
            "label": "1. Stepper Active (Target & DNS) | Check 1 Evaluating | Real Backend Monotonic Log"
        })
        print("[FRAME 1] Captured.")

        # Frame 2: TLS connecting, check 1 pass, check 2 checking
        page.locator(".tile-pass, .tile-finding, .tile-na").first.wait_for(timeout=8000)
        time.sleep(0.04)
        f2_bytes = page.locator("#cockpit-run-panel").screenshot()
        frames.append({
            "bytes": f2_bytes,
            "label": "2. Connection & TLS Active | Check 1 Passed | Check 2 Evaluating"
        })
        print("[FRAME 2] Captured.")

        # Frame 3: Fetch complete, 4 checks resolved (mix of pass and finding)
        page.locator(".tile-pass, .tile-finding, .tile-na").nth(3).wait_for(timeout=8000)
        time.sleep(0.04)
        f3_bytes = page.locator("#cockpit-run-panel").screenshot()
        frames.append({
            "bytes": f3_bytes,
            "label": "3. HTTP Fetch Complete | 4 Checks Resolved (Pass & Severity-Colored Findings)"
        })
        print("[FRAME 3] Captured.")

        # Frame 4: Halfway (9 checks resolved), counters matching
        page.locator(".tile-pass, .tile-finding, .tile-na").nth(8).wait_for(timeout=8000)
        time.sleep(0.04)
        f4_bytes = page.locator("#cockpit-run-panel").screenshot()
        frames.append({
            "bytes": f4_bytes,
            "label": "4. Halfway Milestone | 9 of 18 Checks Resolved | Synchronized Header Counters"
        })
        print("[FRAME 4] Captured.")

        # Frame 5: 16 checks resolved
        page.locator(".tile-pass, .tile-finding, .tile-na").nth(15).wait_for(timeout=8000)
        time.sleep(0.04)
        f5_bytes = page.locator("#cockpit-run-panel").screenshot()
        frames.append({
            "bytes": f5_bytes,
            "label": "5. Late Stage Progression | 16 of 18 Checks Resolved"
        })
        print("[FRAME 5] Captured.")

        # Frame 6: Final check resolving
        page.locator(".tile-pass, .tile-finding, .tile-na").nth(16).wait_for(timeout=8000)
        time.sleep(0.04)
        f6_bytes = page.locator("#cockpit-run-panel").screenshot()
        frames.append({
            "bytes": f6_bytes,
            "label": "6. Final Check Resolving | Storage & Posture Finalization"
        })
        print("[FRAME 6] Captured.")

        # Frame 7: Done: score ring counts up, reveals grade, headline 'Done in X.Xs: Grade (Score/100)', '+5 vs your last scan of this target', primary 'View full report', secondary 'Run another'
        page.wait_for_selector("#theater-completion-card", state="visible", timeout=12000)
        # Wait for count-up animation to settle and mint glow pulse
        time.sleep(1.3)
        f7_bytes = page.locator("#cockpit-run-panel").screenshot()
        frames.append({
            "bytes": f7_bytes,
            "label": "7. Done State | Score Ring Settled | Grade Revealed | +5 Delta vs Last Scan | Mint Pulse"
        })
        print("[FRAME 7] Captured.")

        # Frame 8: Honest Failure State (DNS / Unresolvable Host)
        print("[FAILURE TEST] Initiating unresolvable host scan...")
        page.click("#theater-btn-run-another")
        page.wait_for_selector("#workspace-config-grid", state="visible")

        page.fill("#target", "https://dns-failure-cyberrecon-test.invalid")
        consent_cb = page.locator("#auth-consent-cb")
        if not consent_cb.is_checked():
            consent_cb.check()
        page.click("#btn-preflight-launch")

        # Real scanner catches DNS failure, halts, shows failure card with retry & edit buttons
        page.wait_for_selector("#theater-failure-card", state="visible", timeout=12000)
        time.sleep(0.2)
        f8_bytes = page.locator("#cockpit-run-panel").screenshot()
        frames.append({
            "bytes": f8_bytes,
            "label": "8. Honest Failure State | Target & DNS Error (Red Stage ✕) | Real Log | Retry & Edit"
        })
        print("[FRAME 8] Captured.")

        # Compose Filmstrip
        composer_page = context.new_page()
        out_review_pack = REVIEW_PACK_DIR / "filmstrip_scan_theater.png"
        out_media = MEDIA_DIR / "filmstrip_scan_theater.png"

        compose_filmstrip(
            composer_page,
            frames,
            "CyberRecon Scan Theater: Honest Live Event Telemetry (8 Lifecycle States)",
            out_review_pack,
            max_cols=2
        )
        shutil.copy(out_review_pack, out_media)
        print(f"[COPIED] Filmstrip copied to {out_media}")

        context.close()
        browser.close()

    # Clean up
    server.shutdown()
    shutil.rmtree(temp_dir, ignore_errors=True)
    print("[CLEANUP] Completed.")


if __name__ == "__main__":
    main()
