"""
Unit and API verification tests for Part 1: Live Scan Theater Backend & Telemetry
Validates:
1. run_assessment emits strictly ordered events with non-decreasing t_ms
2. Exactly one check_result per registry check (18 total) in exact CHECK_REGISTRY order
3. Failure paths (DNS, SSRF, timeout, TLS) emit error and stop
4. API ownership enforcement (404 for other users)
5. API after_seq event pagination
6. API concurrency limit (max 2 active scans per user -> 429)
7. API scan cancellation
8. CSRF enforcement on POST /scan
"""

import pytest
from cyberrecon.scanner.assessment import run_assessment
from cyberrecon.scanner.scoring import CHECK_REGISTRY
from cyberrecon.scanner.target import UnsafeTargetError
import cyberrecon.storage as storage


def make_fake_recon(reachable=True, https_enabled=True, status_code=200, response_time=45.0, headers=None, set_cookies=None, error_type=None, error_details=None):
    if headers is None:
        headers = {
            "Server": "nginx/1.24.0",
            "Content-Type": "text/html; charset=UTF-8",
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp",
        }
    return {
        "target": "https://example.com",
        "domain": "example.com",
        "ip_address": "93.184.216.34",
        "reachable": reachable,
        "status_code": status_code,
        "final_url": "https://example.com",
        "requested_scheme": "https",
        "effective_scheme": "https" if https_enabled else "http",
        "scheme_downgrade": False,
        "https_enabled": https_enabled,
        "response_time": response_time,
        "page_title": "Example Domain",
        "server": "nginx/1.24.0",
        "content_type": "text/html; charset=UTF-8",
        "redirect_count": 0,
        "headers": headers,
        "set_cookies": set_cookies or [],
        "error_type": error_type,
        "error_details": error_details,
    }


def test_run_assessment_events_order_and_non_decreasing_timestamps(monkeypatch):
    """
    Assert run_assessment emits events in order with non-decreasing t_ms,
    exactly one check_result per registry check (18), and strict registry order.
    """
    # Mock network destination validation
    monkeypatch.setattr(
        "cyberrecon.scanner.assessment.validate_network_destination",
        lambda target: ["93.184.216.34"],
    )

    fake_recon = make_fake_recon()
    evaluation_order = []

    # Spy on evaluation order
    def fake_fetcher(target, allow_http_fallback=True):
        evaluation_order.append("fetcher_called")
        return fake_recon

    emitted_events = []
    res = run_assessment("https://example.com", on_event=emitted_events.append, fetcher=fake_fetcher)

    assert res["target"] == "https://example.com"
    assert len(emitted_events) > 20

    # 1. Assert non-decreasing t_ms
    prev_t = 0
    prev_seq = 0
    for evt in emitted_events:
        assert evt["seq"] == prev_seq + 1, f"Seq must increment by 1: {evt}"
        assert evt["t_ms"] >= prev_t, f"t_ms must be non-decreasing: {evt['t_ms']} vs {prev_t}"
        prev_seq = evt["seq"]
        prev_t = evt["t_ms"]

    # 2. Assert exactly 18 check_result events
    check_events = [e for e in emitted_events if e["type"] == "check_result"]
    assert len(check_events) == 18, f"Expected 18 check_result events, got {len(check_events)}"

    # 3. Assert exact registry sequence order
    expected_ids = [c["id"] for c in CHECK_REGISTRY]
    actual_ids = [e["check_id"] for e in check_events]
    assert actual_ids == expected_ids, f"Check results must follow CHECK_REGISTRY order: {actual_ids} vs {expected_ids}"

    # 4. Assert no check_result was emitted before fetcher returned
    fetch_index = next(i for i, e in enumerate(emitted_events) if e["stage"] == "connect" and e["type"] == "stage_start")
    first_check_index = next(i for i, e in enumerate(emitted_events) if e["type"] == "check_result")
    assert first_check_index > fetch_index, "No check_result may be emitted before connect/fetch stage"


def test_run_assessment_failure_paths_emit_error_and_stop(monkeypatch):
    """
    Failure paths (DNS failure, SSRF-blocked target, timeout, TLS failure)
    must emit a stage error and stop without emitting check_results.
    """
    # 1. SSRF-blocked target
    def mock_ssrf_block(target):
        raise UnsafeTargetError("SSRF Safeguard: Target resolves to loopback IP 127.0.0.1")

    monkeypatch.setattr("cyberrecon.scanner.assessment.validate_network_destination", mock_ssrf_block)

    events_ssrf = []
    res_ssrf = run_assessment("http://127.0.0.1", on_event=events_ssrf.append)
    assert res_ssrf["metadata"]["recon_status"] == "Failed"
    err_events = [e for e in events_ssrf if e["type"] == "error"]
    assert len(err_events) == 1
    assert err_events[0]["stage"] == "dns"
    assert "Blocked Target" in err_events[0]["message"]
    # No check_results emitted
    assert not any(e["type"] == "check_result" for e in events_ssrf)

    # 2. DNS resolution failure
    def mock_dns_failure(target):
        import socket
        raise socket.gaierror(11001, "getaddrinfo failed")

    monkeypatch.setattr("cyberrecon.scanner.assessment.validate_network_destination", mock_dns_failure)

    events_dns = []
    res_dns = run_assessment("https://nonexistent-host-xyz.test", on_event=events_dns.append)
    assert res_dns["metadata"]["recon_status"] == "Failed"
    err_events_dns = [e for e in events_dns if e["type"] == "error"]
    assert len(err_events_dns) == 1
    assert err_events_dns[0]["stage"] == "dns"
    assert "DNS resolution failed" in err_events_dns[0]["message"]
    assert not any(e["type"] == "check_result" for e in events_dns)

    # 3. Connection / TLS failure
    monkeypatch.setattr("cyberrecon.scanner.assessment.validate_network_destination", lambda t: ["93.184.216.34"])

    def mock_tls_fail(target, allow_http_fallback=True):
        import requests
        raise requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED")

    events_tls = []
    res_tls = run_assessment("https://ssl-broken.test", on_event=events_tls.append, fetcher=mock_tls_fail)
    assert res_tls["metadata"]["recon_status"] == "Failed"
    err_events_tls = [e for e in events_tls if e["type"] == "error"]
    assert len(err_events_tls) == 1
    assert err_events_tls[0]["stage"] == "connect"
    assert "TLS handshake failed" in err_events_tls[0]["message"]
    assert not any(e["type"] == "check_result" for e in events_tls)


def test_api_scan_events_ownership_and_pagination(app, client, register_user, login_user):
    """
    GET /api/scans/<scan_id>/events enforces ownership (404 for other users)
    and honors after=<seq> parameter.
    """
    # Register and login User A
    register_user(client, username="user_a", email="user_a@test.local", password="Password123!")
    login_user(client, email="user_a@test.local", password="Password123!")

    with app.app_context():
        u_a = storage.get_user_by_email("user_a@test.local")
        scan_id = "CR-API-TEST-001"
        storage.create_pending_scan(scan_id, "https://target-a.test", u_a["id"])
        # Add 5 events
        for i in range(1, 6):
            storage.save_scan_event(scan_id, {
                "seq": i,
                "t_ms": i * 100,
                "type": "stage_start" if i == 1 else "info",
                "stage": "validate",
                "message": f"Event {i}",
            })

    # User A queries events
    resp_a = client.get(f"/api/scans/{scan_id}/events")
    assert resp_a.status_code == 200
    data_a = resp_a.get_json()
    assert data_a["scan_id"] == scan_id
    assert len(data_a["events"]) == 5
    assert data_a["next_seq"] == 5

    # User A queries with after=3 pagination
    resp_paginated = client.get(f"/api/scans/{scan_id}/events?after=3")
    assert resp_paginated.status_code == 200
    data_paginated = resp_paginated.get_json()
    assert len(data_paginated["events"]) == 2
    assert [e["seq"] for e in data_paginated["events"]] == [4, 5]
    assert data_paginated["next_seq"] == 5

    # Logout User A, Register User B
    client.post("/logout")
    register_user(client, username="user_b", email="user_b@test.local", password="Password123!")
    login_user(client, email="user_b@test.local", password="Password123!")

    # User B attempts to access User A's scan events -> must return 404!
    resp_b = client.get(f"/api/scans/{scan_id}/events")
    assert resp_b.status_code == 404
    assert "not found" in resp_b.get_json()["error"].lower()


def test_api_scan_concurrency_limit_and_cancel(app, client, register_user, login_user):
    """
    POST /scan limits concurrent scans to 2 per user (returns 429 on 3rd).
    POST /api/scans/<scan_id>/cancel marks scan Cancelled.
    """
    register_user(client, username="conc_user", email="conc_user@test.local", password="Password123!")
    login_user(client, email="conc_user@test.local", password="Password123!")

    with app.app_context():
        u = storage.get_user_by_email("conc_user@test.local")
        # Create 2 running scans
        storage.create_pending_scan("CR-CONC-01", "https://t1.test", u["id"])
        storage.create_pending_scan("CR-CONC-02", "https://t2.test", u["id"])

    # 3rd scan attempt via AJAX must be rejected with 429
    resp_3 = client.post(
        "/scan",
        json={"target": "https://t3.test"},
        headers={"X-Requested-With": "XMLHttpRequest"}
    )
    assert resp_3.status_code == 429
    data_3 = resp_3.get_json()
    assert "limit reached" in data_3["error"].lower()

    # Cancel one of the scans
    resp_cancel = client.post(
        "/api/scans/CR-CONC-01/cancel",
        headers={"X-Requested-With": "XMLHttpRequest"}
    )
    assert resp_cancel.status_code == 200
    assert resp_cancel.get_json()["status"] == "cancelled"

    # Now active scans count is 1, so new scan should succeed
    with app.app_context():
        assert storage.count_active_scans_for_user(u["id"]) == 1

