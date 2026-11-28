"""
Unit tests for CyberRecon Practice Target (scripts/practice_target.py).

Verifies:
1. Only Python standard library imports are used (no third-party dependencies).
2. Refuses to bind to non-loopback addresses (0.0.0.0, public IPs, RFC 1918 IPs).
3. Serves the safe practice HTML page on 127.0.0.1.
4. Step 0 (baseline) serves page with security headers missing and Server header present.
5. Dynamic control file updates change response headers instantly in fix-first order:
   - Step 1: Content Security Policy (CR-003)
   - Step 2: Clickjacking Protection (CR-004)
   - Step 3: MIME-Type Sniffing Defense (CR-005)
   - Step 4: Referrer Policy (CR-008)
   - Step 5: Permissions Policy (CR-009) & Server Suppression
6. Strict path and method security:
   - Only / and /index.html return the static page; unknown paths return 404.
   - Non-GET/HEAD methods (POST, PUT, DELETE) are refused with 405 Method Not Allowed.
7. Reset CLI flag (--reset) resets control file to step 0 and exits cleanly.
8. Default practice port is 8765.
"""

import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request
import urllib.error
import pytest

from scripts.practice_target import (
    PracticeTargetServer,
    load_target_configuration,
    DEFAULT_HOST,
    DEFAULT_PORT,
)


def test_practice_target_default_port():
    """Verify default practice port is 8765."""
    assert DEFAULT_PORT == 8765


def test_practice_target_docstring_and_security_constraints():
    """Docstring must state it serves one static page, has no vulnerable code, and refuses non-loopback binds."""
    import scripts.practice_target as pt
    doc = pt.__doc__ or ""
    assert "Serves ONE static" in doc or "static" in doc.lower()
    assert "no vulnerable code" in doc.lower()
    assert "refuses non-loopback" in doc.lower()


def test_practice_target_standard_library_only():
    """Verify scripts/practice_target.py strictly uses the Python standard library."""
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "practice_target.py"
    with open(script_path, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=str(script_path))

    imported_modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported_modules.add(node.module.split(".")[0])

    stdlib_whitelist = {
        "__future__",
        "argparse",
        "ast",
        "http",
        "json",
        "os",
        "pathlib",
        "socketserver",
        "subprocess",
        "sys",
        "threading",
        "typing",
        "urllib",
        "time",
    }
    disallowed = imported_modules - stdlib_whitelist
    assert not disallowed, f"scripts/practice_target.py imports non-standard library modules: {disallowed}"


def test_practice_target_refuses_non_loopback_binding():
    """PracticeTargetServer must refuse to bind to any non-loopback address."""
    with pytest.raises(ValueError) as exc:
        PracticeTargetServer(host="0.0.0.0", port=0)
    assert "refuses to bind to non-loopback host" in str(exc.value)

    with pytest.raises(ValueError) as exc2:
        PracticeTargetServer(host="192.168.1.100", port=0)
    assert "refuses to bind to non-loopback host" in str(exc2.value)


def test_practice_target_cli_refuses_non_loopback():
    """CLI execution with --host 0.0.0.0 must exit with error code 1."""
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "practice_target.py"
    res = subprocess.run(
        [sys.executable, str(script_path), "--host", "0.0.0.0"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 1
    assert "Refusing to bind to non-loopback address '0.0.0.0'" in res.stderr


def test_practice_target_step_progression_via_control_file():
    """Verify all 5 hardening challenge steps update headers instantly in fix-first order."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        ctrl_path = tf.name
        json.dump({"step": 0}, tf)

    server = PracticeTargetServer(host=DEFAULT_HOST, port=0, control_file=ctrl_path)
    server.start()

    try:
        req = urllib.request.Request(server.url)

        # Step 0: Baseline (all missing, server header present)
        with urllib.request.urlopen(req) as resp:
            headers = dict(resp.headers)
            body = resp.read().decode("utf-8")
            assert "Content-Security-Policy" not in headers
            assert "X-Frame-Options" not in headers
            assert "X-Content-Type-Options" not in headers
            assert "Referrer-Policy" not in headers
            assert "Permissions-Policy" not in headers
            assert "Server" in headers
            assert "CyberRecon Practice Target" in body

        # Step 1: Content Security Policy (CR-003 - highest impact)
        with open(ctrl_path, "w", encoding="utf-8") as f:
            json.dump({"step": 1}, f)

        with urllib.request.urlopen(req) as resp:
            headers = dict(resp.headers)
            assert headers.get("Content-Security-Policy") == "default-src 'self'"
            assert "X-Frame-Options" not in headers
            assert "X-Content-Type-Options" not in headers

        # Step 2: Clickjacking protection (CR-004 - reaches Grade A!)
        with open(ctrl_path, "w", encoding="utf-8") as f:
            json.dump({"step": 2}, f)

        with urllib.request.urlopen(req) as resp:
            headers = dict(resp.headers)
            assert headers.get("Content-Security-Policy") == "default-src 'self'"
            assert headers.get("X-Frame-Options") == "DENY"
            assert "X-Content-Type-Options" not in headers

        # Step 3: MIME sniffing defense (CR-005 - Grade A 97/100)
        with open(ctrl_path, "w", encoding="utf-8") as f:
            json.dump({"step": 3}, f)

        with urllib.request.urlopen(req) as resp:
            headers = dict(resp.headers)
            assert headers.get("Content-Security-Policy") == "default-src 'self'"
            assert headers.get("X-Frame-Options") == "DENY"
            assert headers.get("X-Content-Type-Options") == "nosniff"
            assert "Referrer-Policy" not in headers

        # Step 4: Referrer Policy (CR-008 - 100/100)
        with open(ctrl_path, "w", encoding="utf-8") as f:
            json.dump({"step": 4}, f)

        with urllib.request.urlopen(req) as resp:
            headers = dict(resp.headers)
            assert headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
            assert "Permissions-Policy" not in headers

        # Step 5: Permissions Policy & Server Suppression
        with open(ctrl_path, "w", encoding="utf-8") as f:
            json.dump({"step": 5}, f)

        with urllib.request.urlopen(req) as resp:
            headers = dict(resp.headers)
            assert headers.get("Permissions-Policy") == "camera=(), microphone=(), geolocation=()"
            assert "Server" not in headers
            assert headers.get("Content-Security-Policy") == "default-src 'self'"
            assert headers.get("X-Frame-Options") == "DENY"
            assert headers.get("X-Content-Type-Options") == "nosniff"
            assert headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"

    finally:
        server.stop()
        if os.path.exists(ctrl_path):
            os.remove(ctrl_path)


def test_practice_target_routes_and_methods():
    """Verify practice target serves static page at root, 404s on other paths, and refuses non-GET/HEAD methods."""
    server = PracticeTargetServer(host=DEFAULT_HOST, port=0)
    server.start()

    try:
        # GET / -> 200
        req_root = urllib.request.Request(f"{server.url}/")
        with urllib.request.urlopen(req_root) as resp:
            assert resp.status == 200
            assert "CyberRecon Practice Target" in resp.read().decode("utf-8")

        # GET /index.html -> 200
        req_idx = urllib.request.Request(f"{server.url}/index.html")
        with urllib.request.urlopen(req_idx) as resp:
            assert resp.status == 200

        # GET /unknown_path -> 404
        with pytest.raises(urllib.error.HTTPError) as exc_404:
            urllib.request.urlopen(f"{server.url}/arbitrary_path_that_does_not_exist")
        assert exc_404.value.code == 404

        # POST /non_control -> 405 Method Not Allowed
        req_post = urllib.request.Request(f"{server.url}/test", data=b"payload", method="POST")
        with pytest.raises(urllib.error.HTTPError) as exc_post:
            urllib.request.urlopen(req_post)
        assert exc_post.value.code == 405

        # PUT / -> 405 Method Not Allowed
        req_put = urllib.request.Request(f"{server.url}/", data=b"payload", method="PUT")
        with pytest.raises(urllib.error.HTTPError) as exc_put:
            urllib.request.urlopen(req_put)
        assert exc_put.value.code == 405

        # DELETE / -> 405 Method Not Allowed
        req_del = urllib.request.Request(f"{server.url}/", method="DELETE")
        with pytest.raises(urllib.error.HTTPError) as exc_del:
            urllib.request.urlopen(req_del)
        assert exc_del.value.code == 405

    finally:
        server.stop()


def test_practice_target_reset_cli():
    """Verify python scripts/practice_target.py --reset resets control file to step 0."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        ctrl_path = tf.name
        json.dump({"step": 4, "csp": True}, tf)

    script_path = Path(__file__).resolve().parents[1] / "scripts" / "practice_target.py"
    res = subprocess.run(
        [sys.executable, str(script_path), "--control-file", ctrl_path, "--reset"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0
    assert "Reset" in res.stdout
    assert "step 0" in res.stdout

    with open(ctrl_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["step"] == 0
    assert data["csp"] is False

    if os.path.exists(ctrl_path):
        os.remove(ctrl_path)


def test_practice_target_env_var_overrides(monkeypatch):
    """Environment variables configure practice target headers."""
    monkeypatch.setenv("PRACTICE_STEP", "3")
    monkeypatch.setenv("PRACTICE_REFERRER_POLICY", "1")

    cfg = load_target_configuration(control_file=None)
    assert cfg["step"] == 3
    assert cfg["csp"] is True
    assert cfg["x_frame_options"] is True
    assert cfg["nosniff"] is True
    assert cfg["referrer_policy"] is True
    assert cfg["permissions_policy"] is False
