"""
Part 2: Report Spark & Full Parity Verification & Screenshot Generator
Produces visual and structural evidence for:
1. On-screen report page (/assessments/<id>) in 1440px dark & light modes.
2. Score waterfall calculation & posture ring count-up.
3. Fix-first findings cards with severity rails, human labels, plain_why, mono evidence, remediation tabs.
4. 18-tile verification grid.
5. Error page / subpath scope notice banner.
6. Standalone printable HTML report export.
7. PDF report generation for github.com and facebook.com with text extraction verification.
"""

import io
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
import pypdf

SCRIPT_PATH = Path(__file__).resolve()
PROJECT_ROOT = SCRIPT_PATH.parents[1]
SRC_DIR = PROJECT_ROOT / "src"
SCRIPTS_DIR = PROJECT_ROOT / "scripts"

for p in (str(SRC_DIR), str(PROJECT_ROOT), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from werkzeug.security import generate_password_hash
import werkzeug.serving
from playwright.sync_api import sync_playwright

import cyberrecon.storage as storage
from cyberrecon.app import create_app
from cyberrecon.scanner.scoring import (
    CHECK_REGISTRY,
    calculate_posture_score,
    calculate_score_waterfall,
    SCORE_VERSION,
)
from cyberrecon.scanner.export import (
    generate_pdf_report,
    generate_csv_report,
    enrich_finding,
    sort_findings_fix_first,
    sanitize_export_filename,
)

MEDIA_DIR = Path(r"C:\Users\sujal\.gemini\antigravity\brain\71fa947f-48b8-4e67-bbb9-1ef88520f8b9\media")
MEDIA_DIR.mkdir(parents=True, exist_ok=True)
EXPORTS_DIR = PROJECT_ROOT / "audit_exports"
EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
SCREENSHOTS_DIR = PROJECT_ROOT / "audit_screenshots"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

CHECK_MAP = {c["id"]: c for c in CHECK_REGISTRY}
DEMO_EMAIL = "spark_reviewer@cyberrecon.local"
DEMO_PASS = "SparkPass123!"


def find_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def make_finding(check_id, evidence=None):
    cm = CHECK_MAP[check_id]
    f = {
        "finding_code": check_id,
        "name": cm["name"],
        "category": cm["category"],
        "severity": cm["severity"],
        "confidence": "High",
        "affected_component": "HTTP Headers",
        "cwe": cm.get("cwe", "CWE-693"),
        "owasp": cm.get("owasp", "A05:2021"),
        "evidence": evidence or f"Observed default testing header for {cm['name']}",
        "description": cm["plain_why"],
        "recommendation": cm["plain_fix"],
    }
    return enrich_finding(f)


def run_exports_verification():
    print("[1/3] Verifying and generating GitHub & Facebook fixture exports...")
    # 1. GitHub fixture
    github_scan = {
        "scan_id": "CR-GITHUB-DEMO",
        "target": "https://github.com",
        "domain": "github.com",
        "ip_address": "140.82.121.4",
        "final_url": "https://github.com/",
        "http_status": 200,
        "https_enabled": 1,
        "duration_ms": 195,
        "server": "GitHub.com",
        "content_type": "text/html; charset=utf-8",
        "started_at": "2026-11-20 18:10:00",
    }
    github_findings = [
        make_finding("CR-006", "Server: GitHub.com"),
        make_finding("CR-009", "Permissions-Policy header not present"),
        make_finding("CR-013", "Cross-Origin-Opener-Policy not present"),
    ]
    github_posture = calculate_posture_score(github_findings)
    github_pdf = generate_pdf_report(github_scan, github_findings, github_posture)
    (EXPORTS_DIR / "report_github_parity.pdf").write_bytes(github_pdf)
    
    # Text extraction verification
    reader_gh = pypdf.PdfReader(io.BytesIO(github_pdf))
    gh_text = "\n".join(f"--- PAGE {i+1} ---\n" + p.extract_text() for i, p in enumerate(reader_gh.pages))
    (EXPORTS_DIR / "report_github_extracted.txt").write_text(gh_text, encoding="utf-8")
    
    assert "CYBERRECON ASSESSMENT REPORT" in gh_text
    assert "github.com" in gh_text
    assert "140.82.121.4" in gh_text
    assert "CR-006" in gh_text
    assert "CR-009" in gh_text
    assert "CR-013" in gh_text
    assert "CWE-693" in gh_text
    assert "Configure security headers according to standard best practices." not in gh_text
    print("  -> GitHub PDF generated & verified (zero generic text, all sections & CWEs intact).")

    # 2. Facebook fixture
    facebook_scan = {
        "scan_id": "CR-FACEBOOK-DEMO",
        "target": "https://facebook.com",
        "domain": "facebook.com",
        "ip_address": "157.240.229.35",
        "final_url": "https://www.facebook.com/",
        "http_status": 200,
        "https_enabled": 1,
        "duration_ms": 210,
        "server": "proxygen-reverse-proxy",
        "content_type": "text/html; charset=utf-8",
        "started_at": "2026-11-20 18:15:00",
    }
    facebook_findings = [
        make_finding("CR-006", "Server: proxygen-reverse-proxy"),
        make_finding("CR-009", "Permissions-Policy header not present"),
        make_finding("CR-014", "Cross-Origin-Resource-Policy not present"),
    ]
    facebook_posture = calculate_posture_score(facebook_findings)
    facebook_pdf = generate_pdf_report(facebook_scan, facebook_findings, facebook_posture)
    (EXPORTS_DIR / "report_facebook_parity.pdf").write_bytes(facebook_pdf)

    reader_fb = pypdf.PdfReader(io.BytesIO(facebook_pdf))
    fb_text = "\n".join(f"--- PAGE {i+1} ---\n" + p.extract_text() for i, p in enumerate(reader_fb.pages))
    (EXPORTS_DIR / "report_facebook_extracted.txt").write_text(fb_text, encoding="utf-8")
    
    assert "CYBERRECON ASSESSMENT REPORT" in fb_text
    assert "facebook.com" in fb_text
    assert "157.240.229.35" in fb_text
    assert "CR-014" in fb_text
    assert "CWE-693" in fb_text
    assert "Configure security headers according to standard best practices." not in fb_text
    print("  -> Facebook PDF generated & verified.")


def seed_spark_database(db_path):
    print("[2/3] Seeding demo assessments in temporary database...")
    os.environ["CYBERRECON_DB_PATH"] = db_path
    storage.DATABASE_PATH = Path(db_path)
    storage.initialize_database()
    user_id = storage.create_user("spark_reviewer", DEMO_EMAIL, generate_password_hash(DEMO_PASS))

    # Assessment 1: Rich HTTPS Assessment (vultest-pro.git)
    # Findings spanning High, Medium, Low, Info to showcase full rail spectrum & waterfall
    findings_1 = [
        make_finding("CR-001", "Content-Security-Policy header completely missing from HTTP response"),
        make_finding("CR-003", "X-Frame-Options not set, allowing iframe framing"),
        make_finding("CR-004", "X-Content-Type-Options missing or not 'nosniff'"),
        make_finding("CR-008", "Strict-Transport-Security preload directive missing"),
        make_finding("CR-006", "Server header discloses: nginx/1.24.0 (Ubuntu)"),
    ]
    data_1 = {
        "metadata": {
            "scan_id": "CR-SPARK-HTTPS",
            "started_at": "2026-11-20 18:20:00",
            "duration_ms": 340,
            "recon_status": "Completed",
            "analysis_status": "Completed",
            "checks_performed": 18,
        },
        "recon": {
            "target": "https://vultest-pro.git",
            "domain": "vultest-pro.git",
            "ip_address": "198.51.100.25",
            "final_url": "https://vultest-pro.git/",
            "status_code": 200,
            "http_status": 200,
            "https_enabled": 1,
            "duration_ms": 340,
            "response_time": 0.082,
            "redirect_count": 0,
            "page_title": "VulTest Pro Application Gateway",
            "server": "nginx/1.24.0 (Ubuntu)",
            "content_type": "text/html; charset=UTF-8",
        },
        "findings": findings_1,
        "target": "https://vultest-pro.git",
    }
    storage.save_assessment(data_1, user_id)

    # Seed honest events for Scan Replay strip
    events = [
        (1, 0, "stage_start", "validate", "Validating target hostname and protocol", None, None),
        (2, 4, "stage_done", "validate", "Target https://vultest-pro.git is well-formed", None, None),
        (3, 5, "stage_start", "dns", "Querying DNS A/AAAA records for vultest-pro.git", None, None),
        (4, 38, "stage_done", "dns", "Resolved vultest-pro.git to 198.51.100.25", None, None),
        (5, 39, "stage_start", "connect", "Establishing TLS 1.3 handshake on port 443", None, None),
        (6, 115, "stage_done", "connect", "TLS handshake verified (TLSv1.3, AES-256-GCM)", None, None),
        (7, 116, "stage_start", "fetch", "Sending GET / HTTP/1.1 request", None, None),
        (8, 210, "stage_done", "fetch", "Received HTTP 200 OK (2.4 KB)", None, None),
        (9, 211, "stage_start", "collect", "Parsing headers and security flags", None, None),
        (10, 240, "stage_done", "collect", "Collected 14 response headers", None, None),
        (11, 241, "stage_start", "checks", "Executing 18 security configuration checks", None, None),
        (12, 335, "stage_done", "checks", "All 18 checks evaluated (5 findings, 13 passed)", None, None),
    ]
    with storage.get_connection() as conn:
        for seq, t_ms, etype, stage, msg, cid, st in events:
            conn.execute(
                "INSERT INTO scan_events (scan_id, seq, t_ms, type, stage, message, check_id, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("CR-SPARK-HTTPS", seq, t_ms, etype, stage, msg, cid, st)
            )

    # Assessment 2: HTTP Unencrypted Assessment (http://insecure-api.local)
    findings_2 = [
        make_finding("CR-002", "Unencrypted HTTP transport detected"),
        make_finding("CR-003", "Missing X-Frame-Options"),
        make_finding("CR-006", "Server header discloses Apache/2.4.52"),
    ]
    data_2 = {
        "metadata": {
            "scan_id": "CR-SPARK-HTTP",
            "started_at": "2026-11-20 18:25:00",
            "duration_ms": 280,
            "recon_status": "Completed",
            "analysis_status": "Completed",
            "checks_performed": 18,
        },
        "recon": {
            "target": "http://insecure-api.local",
            "domain": "insecure-api.local",
            "ip_address": "192.0.2.77",
            "final_url": "http://insecure-api.local/login",
            "status_code": 200,
            "http_status": 200,
            "https_enabled": 0,
            "duration_ms": 280,
            "response_time": 0.095,
            "redirect_count": 1,
            "page_title": "Internal Auth Endpoint",
            "server": "Apache/2.4.52 (Debian)",
            "content_type": "text/html; charset=UTF-8",
        },
        "findings": findings_2,
        "target": "http://insecure-api.local",
    }
    storage.save_assessment(data_2, user_id)

    # Assessment 3: 404 Error Page (https://portal.example.org/missing-resource)
    findings_3 = [
        make_finding("CR-004", "Missing nosniff flag"),
    ]
    data_3 = {
        "metadata": {
            "scan_id": "CR-SPARK-404",
            "started_at": "2026-11-20 18:30:00",
            "duration_ms": 190,
            "recon_status": "Completed",
            "analysis_status": "Completed",
            "checks_performed": 18,
        },
        "recon": {
            "target": "https://portal.example.org/missing-resource",
            "domain": "portal.example.org",
            "ip_address": "203.0.113.88",
            "final_url": "https://portal.example.org/missing-resource",
            "status_code": 404,
            "http_status": 404,
            "https_enabled": 1,
            "duration_ms": 190,
            "response_time": 0.045,
            "redirect_count": 0,
            "page_title": "404 Not Found",
            "server": "Cloudflare",
            "content_type": "text/html; charset=UTF-8",
        },
        "findings": findings_3,
        "target": "https://portal.example.org/missing-resource",
    }
    storage.save_assessment(data_3, user_id)

    print(f"  -> Demo assessments seeded successfully for {DEMO_EMAIL}.")
    return user_id


def capture_all_report_visuals():
    temp_dir = tempfile.mkdtemp(prefix="spark_evidence_")
    db_path = os.path.join(temp_dir, "spark_test.db")

    try:
        run_exports_verification()
        seed_spark_database(db_path)

        port = find_free_port()
        server_url = f"http://127.0.0.1:{port}"

        os.environ["CYBERRECON_DB_PATH"] = db_path
        os.environ["SECRET_KEY"] = "report_spark_evidence_key_2026"
        os.environ["FLASK_ENV"] = "development"
        storage.DATABASE_PATH = Path(db_path)

        app = create_app({
            "TESTING": False,
            "CSRF_PROTECTION_ENABLED": False,
        })
        server = werkzeug.serving.make_server("127.0.0.1", port, app, threaded=True)
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()
        time.sleep(1.2)
        print(f"[3/3] Test server running at {server_url}. Launching Playwright...")

        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            context = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
            page = context.new_page()

            # 1. Login
            page.goto(f"{server_url}/login", wait_until="domcontentloaded")
            page.fill("#email", DEMO_EMAIL)
            page.fill("#password", DEMO_PASS)
            page.click("button[type='submit']")
            page.wait_for_url("**/dashboard", timeout=10000)
            page.wait_for_timeout(500)

            # 2. Main On-Screen Report (1440 Dark)
            page.goto(f"{server_url}/assessments/CR-SPARK-HTTPS", wait_until="domcontentloaded")
            page.wait_for_selector(".report-header-card", timeout=8000)
            page.wait_for_function("document.fonts.ready")
            time.sleep(0.8) # Wait for score ring animation settle

            def save_img(filename):
                p1 = MEDIA_DIR / filename
                p2 = SCREENSHOTS_DIR / filename
                page.screenshot(path=str(p1), full_page=False)
                shutil.copyfile(p1, p2)
                print(f"  Captured: {filename}")

            def save_full_img(filename):
                p1 = MEDIA_DIR / filename
                p2 = SCREENSHOTS_DIR / filename
                page.screenshot(path=str(p1), full_page=True)
                shutil.copyfile(p1, p2)
                print(f"  Captured Full: {filename}")

            # Capture 1: Main Report 1440 Dark
            save_full_img("report_spark_1440_dark.png")

            # Capture 2: Score & Waterfall close-up
            waterfall_card = page.locator(".waterfall-card")
            p_close = MEDIA_DIR / "report_spark_score_waterfall_closeup.png"
            waterfall_card.screenshot(path=str(p_close))
            shutil.copyfile(p_close, SCREENSHOTS_DIR / "report_spark_score_waterfall_closeup.png")
            print("  Captured: report_spark_score_waterfall_closeup.png")

            # Capture 3: Findings Section close-up with expanded card & tabs
            findings_sec = page.locator(".findings-feed")
            # Expand first finding if collapsed
            first_finding = page.locator(".finding-card").first
            first_finding.click()
            time.sleep(0.3)
            p_find = MEDIA_DIR / "report_spark_findings_closeup.png"
            findings_sec.screenshot(path=str(p_find))
            shutil.copyfile(p_find, SCREENSHOTS_DIR / "report_spark_findings_closeup.png")
            print("  Captured: report_spark_findings_closeup.png")

            # Capture 4: 18-Tile Verification Grid
            passed_sec = page.locator(".passed-grid-card")
            p_grid = MEDIA_DIR / "report_spark_passed_checks_grid.png"
            passed_sec.screenshot(path=str(p_grid))
            shutil.copyfile(p_grid, SCREENSHOTS_DIR / "report_spark_passed_checks_grid.png")
            print("  Captured: report_spark_passed_checks_grid.png")

            # Capture 5: Light Mode Report (1440 Light)
            page.evaluate("document.documentElement.setAttribute('data-theme', 'light'); localStorage.setItem('cyberrecon-theme', 'light');")
            time.sleep(0.4)
            save_full_img("report_spark_1440_light.png")

            # Capture 6: HTTP Unencrypted Warning Report & Notice Banner
            page.evaluate("document.documentElement.setAttribute('data-theme', 'dark'); localStorage.setItem('cyberrecon-theme', 'dark');")
            page.goto(f"{server_url}/assessments/CR-SPARK-HTTP", wait_until="domcontentloaded")
            page.wait_for_selector(".report-header-card", timeout=8000)
            time.sleep(0.6)
            save_full_img("report_spark_http_warning_1440_dark.png")

            # Capture 7: 404 Audit Scope Notice Banner
            page.goto(f"{server_url}/assessments/CR-SPARK-404", wait_until="domcontentloaded")
            page.wait_for_selector(".notice-banner-warning", timeout=8000)
            time.sleep(0.5)
            notice_banner = page.locator(".notice-banner-warning")
            p_notice = MEDIA_DIR / "report_spark_404_notice_closeup.png"
            notice_banner.screenshot(path=str(p_notice))
            shutil.copyfile(p_notice, SCREENSHOTS_DIR / "report_spark_404_notice_closeup.png")
            print("  Captured: report_spark_404_notice_closeup.png")

            # Capture 8: Standalone Printable HTML Export
            with page.expect_download() as download_info:
                page.evaluate(f"window.location.href = '{server_url}/assessments/CR-SPARK-HTTPS/report'")
            download = download_info.value
            dl_path = download.path()
            with open(dl_path, "r", encoding="utf-8") as f:
                html_text = f.read()
            (EXPORTS_DIR / "report_standalone_https.html").write_text(html_text, encoding="utf-8")
            page.set_content(html_text)
            page.wait_for_selector(".report", timeout=8000)
            time.sleep(0.5)
            save_full_img("report_standalone_html_export.png")

            browser.close()

        server.shutdown()
        print("Report spark verification and visual captures complete!")

    finally:
        try:
            shutil.rmtree(temp_dir)
        except Exception:
            pass


if __name__ == "__main__":
    capture_all_report_visuals()
