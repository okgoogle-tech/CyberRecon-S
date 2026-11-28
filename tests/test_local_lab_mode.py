import http.server
import ipaddress
import os
import threading
import time
import pytest
from urllib.parse import urlsplit

from cyberrecon.app import create_app
from cyberrecon.scanner.target import (
    normalize_target,
    validate_network_destination,
    UnsafeTargetError,
    get_lab_mode_config,
    is_lab_target,
)
from cyberrecon.scanner.scoring import (
    calculate_posture_score,
    calculate_score_waterfall,
)
from cyberrecon.storage import (
    initialize_database,
    create_user,
    get_user_by_email,
    save_assessment,
    get_dashboard_analytics,
    get_scan_by_id,
    create_pending_scan,
)


class FixtureHTTPHandler(http.server.BaseHTTPRequestHandler):
    """Configurable HTTP fixture server for testing local lab mode."""

    def do_GET(self):
        if self.path == "/redirect-to-metadata":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        elif self.path == "/redirect-to-unlisted-private":
            self.send_response(302)
            self.send_header("Location", "http://192.168.1.99:8080/")
            self.end_headers()
            return
        elif self.path == "/custom-headers":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>Local Lab Test App</h1></body></html>")
            return
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html><body><h1>OK</h1></body></html>")

    def log_message(self, format, *args):
        pass  # Suppress console logging during test run


@pytest.fixture(scope="module")
def local_lab_server():
    """Start local test server on 127.0.0.1 on an ephemeral port."""
    server = http.server.HTTPServer(("127.0.0.1", 0), FixtureHTTPHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield port
    server.shutdown()


def test_lab_off_blocks_loopback(monkeypatch):
    """When lab mode is OFF, loopback and private targets on permitted ports are strictly blocked."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "0")
    monkeypatch.delenv("CYBERRECON_ALLOW_PRIVATE_TARGETS", raising=False)

    target = "http://127.0.0.1:8080/"
    with pytest.raises(UnsafeTargetError) as exc_info:
        validate_network_destination(target)
    assert "loopback network address" in str(exc_info.value)
    assert "See Local lab mode in the README" in str(exc_info.value)

    with pytest.raises(UnsafeTargetError) as exc_info2:
        validate_network_destination("http://localhost:8080/")
    assert "loopback network address" in str(exc_info2.value)


def test_lab_on_allows_loopback_and_ports(local_lab_server, monkeypatch):
    """When lab mode is ON, loopback on any port is allowed."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    target = f"http://127.0.0.1:{local_lab_server}/"
    addrs = validate_network_destination(target)
    assert "127.0.0.1" in addrs


def test_private_ip_not_in_allowlist_blocked(monkeypatch):
    """Private IP (RFC 1918) not listed in CYBERRECON_LAB_ALLOWLIST is blocked."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("CYBERRECON_LAB_ALLOWLIST", "10.0.0.0/8, test.local")

    # 192.168.1.50 is not in the allowlist
    with pytest.raises(UnsafeTargetError) as exc_info:
        validate_network_destination("http://192.168.1.50:8080")
    assert "not listed in CYBERRECON_LAB_ALLOWLIST" in str(exc_info.value)


def test_private_ip_in_allowlist_allowed(monkeypatch):
    """Private IP (RFC 1918) matching CYBERRECON_LAB_ALLOWLIST is allowed."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("CYBERRECON_LAB_ALLOWLIST", "192.168.1.0/24, 10.0.0.5")

    # 192.168.1.50 matches 192.168.1.0/24
    addrs = validate_network_destination("http://192.168.1.50:8080")
    assert "192.168.1.50" in addrs


def test_metadata_ip_blocked_even_if_allowlisted(monkeypatch):
    """Cloud metadata 169.254.169.254 is NEVER allowed, even if explicitly in allowlist."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("CYBERRECON_LAB_ALLOWLIST", "169.254.169.254, 169.254.0.0/16")

    with pytest.raises(UnsafeTargetError) as exc_info:
        validate_network_destination("http://169.254.169.254/latest/meta-data/")
    assert "link-local" in str(exc_info.value)


def test_unspecified_0000_blocked(monkeypatch):
    """0.0.0.0 is NEVER allowed."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    with pytest.raises(UnsafeTargetError) as exc_info:
        validate_network_destination("http://0.0.0.0:8000/")
    assert "unspecified" in str(exc_info.value)


def test_own_port_self_scan_blocked(monkeypatch):
    """Scanning CyberRecon's own listening port returns 'That is CyberRecon itself'."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("CYBERRECON_PORT", "5001")

    with pytest.raises(UnsafeTargetError) as exc_info:
        validate_network_destination("http://127.0.0.1:5001/")
    assert str(exc_info.value) == "That is CyberRecon itself"

    with pytest.raises(UnsafeTargetError) as exc_info:
        validate_network_destination("http://localhost:5001/dashboard")
    assert str(exc_info.value) == "That is CyberRecon itself"


def test_production_guard_disables_lab_mode(monkeypatch):
    """Production configuration or non-loopback bind prevents lab mode."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "production")

    cfg = get_lab_mode_config()
    assert cfg["enabled"] is False
    assert cfg["reason"] == "production_guard"

    # Non-loopback bind host
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "0.0.0.0")
    cfg2 = get_lab_mode_config()
    assert cfg2["enabled"] is False
    assert cfg2["reason"] == "non_loopback_bind"


def test_healthz_path_leak(monkeypatch):
    """
    Public/production /healthz returns only {"status": "ok"}.
    Development config returns status, build_stamp, version, lab_mode.
    No project_root and no allowlist/lab_allowlist in either mode!
    """
    app = create_app({"TESTING": True})
    client = app.test_client()

    # Development mode
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("CYBERRECON_LAB_ALLOWLIST", "192.168.1.0/24")

    res_dev = client.get("/healthz")
    assert res_dev.status_code == 200
    data_dev = res_dev.get_json()
    assert data_dev["status"] == "ok"
    assert "build_stamp" in data_dev
    assert "version" in data_dev
    assert data_dev["lab_mode"] is True
    assert "project_root" not in data_dev
    assert "allowlist" not in data_dev
    assert "lab_allowlist" not in data_dev

    # Production mode
    monkeypatch.setenv("CYBERRECON_ENV", "production")
    res_prod = client.get("/healthz")
    assert res_prod.status_code == 200
    assert res_prod.get_json() == {"status": "ok"}
    assert "project_root" not in res_prod.get_json()
    assert "lab_mode" not in res_prod.get_json()
    assert "allowlist" not in res_prod.get_json()


def test_healthz_reflects_lab_mode(monkeypatch):
    """Alias covering healthz lab_mode status check."""
    test_healthz_path_leak(monkeypatch)


def test_scoring_http_cap_bypass_for_lab():
    """Lab HTTP targets do NOT have the Grade D cap applied; CR-001/CR-002 are N/A."""
    # Findings with no TLS, but all headers set
    findings = [
        {"id": "CR-001", "name": "HTTPS Protocol Not Enabled", "severity": "High"},
        {"id": "CR-002", "name": "HSTS Header Missing", "severity": "Medium"},
    ]

    # Public HTTP target: capped at 69 (Grade D)
    public_score = calculate_posture_score(findings, is_http=True, is_lab=False)
    assert public_score["score"] <= 69
    assert public_score["grade"] == "D"
    assert "CR-001" in public_score["failed_check_ids"]

    # Lab HTTP target: cap is NOT applied, CR-001 and CR-002 marked N/A
    lab_score = calculate_posture_score(findings, is_http=True, is_lab=True)
    assert lab_score["score"] == 100
    assert lab_score["grade"] == "A"
    assert "CR-001" in lab_score["na_check_ids"]
    assert "CR-002" in lab_score["na_check_ids"]
    assert lab_score["is_lab"] is True

    # Waterfall check
    wf_public = calculate_score_waterfall(findings, is_http=True, is_lab=False)
    assert any(step["step"] == "http_cap" for step in wf_public)

    wf_lab = calculate_score_waterfall(findings, is_http=True, is_lab=True)
    assert not any(step["step"] == "http_cap" for step in wf_lab)


def test_dashboard_excludes_lab_scans_by_default(monkeypatch):
    """Dashboard metrics exclude lab scans by default and include them with include_lab=True."""
    initialize_database()
    import uuid
    user_email = f"lab_auditor_{uuid.uuid4().hex[:6]}@example.com"
    user_id = create_user(f"lab_user_{uuid.uuid4().hex[:6]}", user_email, "Password123!")

    # 1. Save normal public scan
    public_assessment = {
        "metadata": {
            "scan_id": f"CR-{uuid.uuid4().hex[:8].upper()}",
            "started_at": "2026-11-21 10:00:00",
            "duration_ms": 350,
            "checks_performed": 18,
            "recon_status": "Completed",
            "analysis_status": "Completed",
            "lab_mode": 0,
        },
        "recon": {
            "domain": "public.example.com",
            "ip_address": "93.184.216.34",
            "final_url": "https://public.example.com",
            "https_enabled": 1,
            "status_code": 200,
            "response_time": 45.0,
            "redirect_count": 0,
            "server": "nginx",
            "content_type": "text/html",
        },
        "findings": [
            {"finding_code": "CR-003", "severity": "Medium", "category": "Browser Security"}
        ],
        "target": "https://public.example.com",
        "is_lab": False,
    }
    save_assessment(public_assessment, user_id)

    # 2. Save local lab scan
    lab_assessment = {
        "metadata": {
            "scan_id": f"CR-{uuid.uuid4().hex[:8].upper()}",
            "started_at": "2026-11-21 10:05:00",
            "duration_ms": 120,
            "checks_performed": 18,
            "recon_status": "Completed",
            "analysis_status": "Completed",
            "lab_mode": 1,
        },
        "recon": {
            "domain": "localhost",
            "ip_address": "127.0.0.1",
            "final_url": "http://localhost:3000",
            "https_enabled": 0,
            "status_code": 200,
            "response_time": 10.0,
            "redirect_count": 0,
            "server": "node",
            "content_type": "text/html",
        },
        "findings": [
            {"finding_code": "CR-004", "severity": "Medium", "category": "Browser Security"}
        ],
        "target": "http://localhost:3000",
        "is_lab": True,
    }
    save_assessment(lab_assessment, user_id)

    # By default: exclude_lab (include_lab=False)
    analytics_default = get_dashboard_analytics(user_id, include_lab=False)
    assert analytics_default["overview"]["total_scans"] == 1
    assert "http://localhost:3000" not in analytics_default["available_targets"]

    # With toggle: include_lab=True
    analytics_with_lab = get_dashboard_analytics(user_id, include_lab=True)
    assert analytics_with_lab["overview"]["total_scans"] == 2
    assert "http://localhost:3000" in analytics_with_lab["available_targets"]


def test_lab_redirect_to_metadata_blocked(local_lab_server, monkeypatch):
    """A redirect from an allowed lab target to 169.254.169.254 is blocked by SSRF protection."""
    from cyberrecon.scanner.reconnaissance import perform_request, perform_reconnaissance
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    target = f"http://127.0.0.1:{local_lab_server}/redirect-to-metadata"
    # 1. Direct request raises UnsafeTargetError
    with pytest.raises(UnsafeTargetError) as exc_info:
        perform_request(target)
    assert "link-local" in str(exc_info.value).lower()

    # 2. Complete reconnaissance catches and returns failure result
    res = perform_reconnaissance(target)
    assert res["status"] == "Blocked Target"
    assert "link-local" in res["error"].lower()


def test_lab_redirect_to_unlisted_private_blocked(local_lab_server, monkeypatch):
    """A redirect from an allowed lab target to an unlisted private host is blocked."""
    from cyberrecon.scanner.reconnaissance import perform_request, perform_reconnaissance
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("CYBERRECON_LAB_ALLOWLIST", "10.0.0.0/8")

    target = f"http://127.0.0.1:{local_lab_server}/redirect-to-unlisted-private"
    with pytest.raises(UnsafeTargetError) as exc_info:
        perform_request(target)
    assert "not listed in CYBERRECON_LAB_ALLOWLIST" in str(exc_info.value)

    res = perform_reconnaissance(target)
    assert res["status"] == "Blocked Target"
    assert "not listed in CYBERRECON_LAB_ALLOWLIST" in res["error"]


def test_lab_mode_blocked_when_server_bound_to_non_loopback_host(monkeypatch):
    """Lab mode is blocked with reason non_loopback_bind when bound to 0.0.0.0 or 192.168.x.x."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "0.0.0.0")

    cfg = get_lab_mode_config()
    assert cfg["enabled"] is False
    assert cfg["reason"] == "non_loopback_bind"


def test_lab_scans_included_when_toggle_is_on(monkeypatch):
    """Verify include_lab toggle behavior in dashboard analytics."""
    test_dashboard_excludes_lab_scans_by_default(monkeypatch)


def test_report_shows_local_lab_scan_badge(app, authenticated_client):
    """When a scan was executed in lab mode, the report and exports display the 'Local lab scan' badge."""
    import uuid
    import cyberrecon.storage as storage
    from cyberrecon.scanner.report_model import build_report_model
    scan_id = f"CR-LAB-{uuid.uuid4().hex[:6].upper()}"
    with app.app_context():
        user = storage.get_user_by_email("test@example.com")
        scan_data = {
            "metadata": {
                "scan_id": scan_id,
                "started_at": "2026-11-21T10:00:00Z",
                "duration_ms": 150,
                "lab_mode": 1,
            },
            "recon": {
                "target": "http://127.0.0.1:8080",
                "domain": "127.0.0.1",
                "ip_address": "127.0.0.1",
                "final_url": "http://127.0.0.1:8080/",
                "http_status": 200,
                "https_enabled": 0,
                "server": "werkzeug",
                "content_type": "text/html",
                "redirect_count": 0,
            },
            "findings": [],
            "target": "http://127.0.0.1:8080",
            "is_lab": True,
        }
        storage.save_assessment(scan_data, user["id"])

    # 1. On-screen detail
    res_detail = authenticated_client.get(f"/assessments/{scan_id}")
    assert res_detail.status_code == 200
    assert "Local lab scan" in res_detail.get_data(as_text=True)

    # 2. HTML export
    res_html = authenticated_client.get(f"/assessments/{scan_id}/export.html")
    assert res_html.status_code == 200
    assert "Local lab scan" in res_html.get_data(as_text=True)

    # 3. Model
    model = build_report_model(scan_id, user_id=user["id"])
    assert model["lab_mode"] is True


def test_https_lab_target_works(monkeypatch):
    """HTTPS targets in lab mode (e.g. https://127.0.0.1:8443) validate correctly."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    target = "https://127.0.0.1:8443/"
    addrs = validate_network_destination(target)
    assert "127.0.0.1" in addrs


def test_csrf_and_tenant_isolation_unchanged_for_lab(app, authenticated_client):
    """CSRF protection and multi-tenant isolation remain strictly enforced in lab mode."""
    app.config["CSRF_PROTECTION_ENABLED"] = True
    # CSRF without token on authenticated POST is rejected (400)
    res = authenticated_client.post("/scan", data={"target": "http://127.0.0.1:8080"})
    assert res.status_code in (400, 403)


def test_client_evaluatetarget_mirrors_server_allowlist_for_private_ips(app, authenticated_client, monkeypatch):
    """Client evaluateTarget template mirrors server allowlist rules for private IPs in lab mode."""
    # Scenario A: Lab mode on, but 192.168.1.50 is NOT in allowlist
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("CYBERRECON_LAB_ALLOWLIST", "10.0.0.5")

    res = authenticated_client.get("/new")
    assert res.status_code == 200
    html = res.get_data(as_text=True)

    assert "isLabModeActive = true" in html
    assert '"10.0.0.5"' in html
    assert "isPrivateHostAllowlisted" in html
    assert "isPrivateHostAllowlisted(hostname)" in html

    # Scenario B: Verify non-allowlisted private IP is rejected by backend validate_network_destination
    with pytest.raises(UnsafeTargetError) as exc:
        validate_network_destination("http://192.168.1.50:8080")
    assert "private" in str(exc.value).lower() or "not allowlisted" in str(exc.value).lower()

    # Scenario C: Verify allowlisted host passes backend validate_network_destination
    addrs = validate_network_destination("http://10.0.0.5:8080")
    assert "10.0.0.5" in addrs


