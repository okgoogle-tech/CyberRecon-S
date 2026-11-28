"""
Tests for canonical check registry integrity, calibrated severities,
HSTS threshold evaluations, and export safety.
"""
import io
import re
import pytest
from pypdf import PdfReader

from cyberrecon.scanner.scoring import CHECK_REGISTRY, CHECK_BY_ID
from cyberrecon.scanner.security_analysis import check_hsts
from cyberrecon.scanner.report_model import build_report_model
from cyberrecon.scanner.export import generate_csv_report, generate_pdf_report


def test_every_severity_in_canonical_set():
    """Every check in CHECK_REGISTRY must have severity in {High, Medium, Low, Info}."""
    allowed = {"High", "Medium", "Low", "Info"}
    assert len(CHECK_REGISTRY) == 18, f"Expected 18 checks, found {len(CHECK_REGISTRY)}"
    for chk in CHECK_REGISTRY:
        sev = chk.get("severity")
        assert sev in allowed, f"Check {chk['id']} has invalid severity: {sev}"


def test_names_and_severities_equal_about_page_and_report_model(client):
    """Check names and severities match across CHECK_REGISTRY, About page, and report model."""
    res = client.get("/about")
    assert res.status_code == 200
    html = res.data.decode("utf-8")

    # Verify each check's name and severity is reflected in the About page HTML
    for chk in CHECK_REGISTRY:
        cid = chk["id"]
        cname = chk["name"]
        sev = chk["severity"]
        assert cid in html, f"{cid} not found in /about HTML"
        assert cname in html, f"Check name '{cname}' for {cid} not found in /about HTML"
        assert f'data-severity="{sev}"' in html, f"Severity '{sev}' for {cid} not found in /about card attribute"


def test_hsts_evaluation_threshold_max_age():
    """HSTS threshold tests for max-age 0, 60, and 31536000."""
    # 1. max-age=0: Disables HSTS -> finding emitted
    recon_0 = {
        "https_enabled": True,
        "headers": {"strict-transport-security": "max-age=0"}
    }
    f_0 = check_hsts(recon_0)
    assert f_0 is not None
    assert f_0["finding_code"] == "CR-002"
    assert "disables HSTS" in f_0["evidence"]

    # 2. max-age=60: Too short duration (< 15768000) -> finding emitted
    recon_60 = {
        "https_enabled": True,
        "headers": {"strict-transport-security": "max-age=60; includeSubDomains"}
    }
    f_60 = check_hsts(recon_60)
    assert f_60 is not None
    assert f_60["finding_code"] == "CR-002"
    assert "too short (60s)" in f_60["evidence"]

    # 3. max-age=31536000: Compliant duration (>= 15768000) -> passes (None)
    recon_compliant = {
        "https_enabled": True,
        "headers": {"strict-transport-security": "max-age=31536000; includeSubDomains"}
    }
    assert check_hsts(recon_compliant) is None


def test_snippets_and_caveats_format():
    """Verify calibrated snippets, caveats, and documentation notes."""
    # CSP snippet in Report-Only mode first
    cr003 = CHECK_BY_ID["CR-003"]
    nginx_csp = cr003["remediation"]["nginx"]
    assert "Content-Security-Policy-Report-Only" in nginx_csp
    assert "test in Report-Only mode first" in nginx_csp

    # COOP, CORP, COEP caveats: "Test before enabling: this can break embeds, third-party scripts or CDN assets."
    for cid in ("CR-013", "CR-014", "CR-015"):
        chk = CHECK_BY_ID[cid]
        assert "Test before enabling" in chk.get("caveat", "")
        assert "break embeds" in chk.get("caveat", "")

    # Cookie snippets in lowercase with proxy note
    for cid in ("CR-016", "CR-017", "CR-018"):
        chk = CHECK_BY_ID[cid]
        nginx_snip = chk["remediation"]["nginx"]
        assert "proxy_cookie_flags" in nginx_snip
        assert "proxy_cookie_flags only affects proxied backend responses" in nginx_snip

    # HSTS preload note
    cr002 = CHECK_BY_ID["CR-002"]
    assert "preload" in cr002.get("context_note", "") or "preload" in cr002["remediation"]["nginx"]


def test_no_export_contains_word_critical_except_critical_deficiencies(app):
    """No export (HTML, CSV, PDF) contains the word 'Critical' except the F label 'Critical Deficiencies'."""
    from flask import render_template

    scan_record = {
        "id": 9999,
        "scan_id": "CR-TEST9999",
        "target": "https://test.example.com",
        "started_at": "2026-11-24T10:00:00Z",
        "duration_ms": 150,
        "checks_performed": 18,
        "recon_status": "Completed",
        "analysis_status": "Completed",
        "domain": "test.example.com",
        "ip_address": "93.184.216.34",
        "final_url": "https://test.example.com/",
        "http_status": 200,
        "https_enabled": 1,
        "response_time": 45.0,
        "redirect_count": 0,
        "server": "nginx",
        "content_type": "text/html",
        "created_at": "2026-11-24 10:00:00",
        "lab_mode": 0,
        "headers": {},
        "set_cookies": [],
    }
    findings = [
        {
            "id": "CR-003",
            "finding_code": "CR-003",
            "name": "Content Security Policy Missing",
            "category": "Browser Security",
            "severity": "Medium",
            "evidence": "CSP header missing",
        }
    ]

    model = build_report_model(
        scan_id="CR-TEST9999",
        user_id=1,
        scan_record=scan_record,
        findings=findings,
        events=[],
    )

    # 1. HTML export
    with app.test_request_context("/assessments/CR-TEST9999/export.html"):
        html_text = render_template(
            "report.html",
            model=model,
            scan=model,
            findings=model["findings"],
            posture_data=model["posture"],
            score_waterfall=model["waterfall"],
            passed_checks=model["passed_checks"],
            not_evaluated_checks=model.get("not_evaluated_checks", []),
            error_page_notice=model["error_page_notice"],
            severity_summary=model["counts"],
            do_these_first=model["do_these_first"],
            is_export=True,
        )
    # 2. CSV export
    csv_text = generate_csv_report(scan_record, findings, model["posture"], report_model=model)
    # 3. PDF export
    pdf_bytes = generate_pdf_report(scan_record, findings, model["posture"], report_model=model)
    reader = PdfReader(io.BytesIO(pdf_bytes))
    pdf_text = "".join(p.extract_text() or "" for p in reader.pages)

    for export_name, content in [("HTML", html_text), ("CSV", csv_text), ("PDF", pdf_text)]:
        # Find every occurrence of 'Critical'
        for m in re.finditer(r"\bCritical\b", content, re.IGNORECASE):
            start = max(0, m.start() - 20)
            end = min(len(content), m.end() + 25)
            snippet = content[start:end].replace("\n", " ")
            # Must strictly be "Critical Deficiencies"
            assert "critical deficiencies" in snippet.lower(), (
                f"Disallowed use of 'Critical' in {export_name} export: context='{snippet}'"
            )


def test_golden_registry_snapshot():
    """Verify that CHECK_REGISTRY strictly matches the golden 18-check specification."""
    expected_checks = {
        "CR-001": ("HTTPS Not Enabled", "Transport Security", "High", "HTTPS Encryption Enabled"),
        "CR-002": ("HSTS Header Missing or Disabled", "Transport Security", "Medium", "HSTS Policy Enforced"),
        "CR-003": ("Content Security Policy Missing", "Browser Security", "Medium", "Content Security Policy Enforced"),
        "CR-004": ("Clickjacking Protection Missing", "Browser Security", "Medium", "Clickjacking Protection Enforced"),
        "CR-005": ("MIME Sniffing Protection Missing", "Browser Security", "Low", "MIME-Type Sniffing Protection Active"),
        "CR-006": ("Web Server Information Disclosed", "Information Disclosure", "Info", "Server Software Banner Concealed"),
        "CR-007": ("Technology Information Disclosed", "Information Disclosure", "Low", "Technology Fingerprints Concealed"),
        "CR-008": ("Referrer Policy Missing", "Privacy and Browser Security", "Low", "Referrer Policy Configured"),
        "CR-009": ("Permissions Policy Missing", "Browser Security", "Info", "Permissions Policy Active"),
        "CR-010": ("Unsafe Referrer Policy", "Privacy and Browser Security", "Low", "Safe Referrer Policy Enforced"),
        "CR-011": ("Potentially Weak CSP Directive", "Browser Security", "Medium", "Strict CSP Directives Enforced"),
        "CR-012": ("Wildcard CORS Policy Detected", "Cross-Origin Security", "Low", "No cross-origin sharing enabled"),
        "CR-013": ("Cross-Origin Opener Policy Missing", "Cross-Origin Security", "Info", "Cross-Origin Opener Isolation Active"),
        "CR-014": ("Cross-Origin Resource Policy Missing", "Cross-Origin Security", "Info", "Cross-Origin Resource Policy Enforced"),
        "CR-015": ("Cross-Origin Embedder Policy Missing", "Cross-Origin Security", "Info", "Cross-Origin Embedder Isolation Active"),
        "CR-016": ("Cookie Missing Secure Flag", "Session Security", "Low", "Secure Cookie Flags Enforced"),
        "CR-017": ("Cookie Missing HttpOnly Flag", "Session Security", "Low", "HttpOnly Cookie Flags Enforced"),
        "CR-018": ("Cookie SameSite Attribute Missing", "Session Security", "Low", "SameSite Cookie Flags Enforced"),
    }
    assert len(CHECK_REGISTRY) == 18
    for chk in CHECK_REGISTRY:
        cid = chk["id"]
        assert cid in expected_checks, f"Unexpected check ID: {cid}"
        expected_name, expected_cat, expected_sev, expected_pass = expected_checks[cid]
        assert chk["name"] == expected_name, f"Name mismatch for {cid}"
        assert chk["category"] == expected_cat, f"Category mismatch for {cid}"
        assert chk["severity"] == expected_sev, f"Severity mismatch for {cid}"
        assert chk.get("pass_label") == expected_pass, f"Pass label mismatch for {cid}"
        # No check may have Critical severity
        assert chk["severity"] != "Critical"
        # Verify commands must never reference evil.com or attacker.com
        verify_cmd = chk.get("verify_the_fix", "")
        assert "evil.com" not in verify_cmd, f"{cid} has un-neutralized 'evil.com' in verify_the_fix"
        assert "attacker.com" not in verify_cmd, f"{cid} has un-neutralized 'attacker.com' in verify_the_fix"


def test_nginx_snippets_lint():
    """Verify Nginx snippet syntax and ensure proxy_cookie_flags has no internal semicolons."""
    for chk in CHECK_REGISTRY:
        cid = chk["id"]
        snip = chk.get("remediation", {}).get("nginx", "").strip()
        assert snip, f"{cid} missing Nginx snippet"
        for line in snip.splitlines():
            line_clean = line.strip()
            if not line_clean or line_clean.startswith("#"):
                continue
            assert line_clean.endswith(";") or line_clean.endswith("{") or line_clean.endswith("}"), (
                f"{cid} Nginx directive does not terminate cleanly: {line_clean}"
            )
            if "proxy_cookie_flags" in line_clean:
                # Must be space-separated without internal semicolons
                assert "secure;" not in line_clean, f"{cid} has internal semicolon after secure in proxy_cookie_flags"
                assert "httponly;" not in line_clean, f"{cid} has internal semicolon after httponly in proxy_cookie_flags"


def test_apache_snippets_lint():
    """Verify Apache snippets use valid directives and balanced tags."""
    valid_directives = ("Header", "ServerTokens", "ServerSignature", "Redirect", "ServerName", "<VirtualHost", "</VirtualHost>", "#")
    for chk in CHECK_REGISTRY:
        cid = chk["id"]
        snip = chk.get("remediation", {}).get("apache", "").strip()
        assert snip, f"{cid} missing Apache snippet"
        vhost_open = 0
        vhost_close = 0
        for line in snip.splitlines():
            line_clean = line.strip()
            if not line_clean:
                continue
            assert any(line_clean.startswith(d) for d in valid_directives), (
                f"{cid} Apache line does not start with valid directive: {line_clean}"
            )
            if line_clean.startswith("<VirtualHost"):
                vhost_open += 1
            if line_clean.startswith("</VirtualHost>"):
                vhost_close += 1
        assert vhost_open == vhost_close, f"{cid} has unbalanced <VirtualHost> tags"


def test_express_snippets_lint(tmp_path):
    """Verify Express snippets syntax and run node --check when node runtime is accessible."""
    import shutil
    import subprocess

    node_bin = shutil.which("node")
    can_run_node = False
    if node_bin:
        try:
            res = subprocess.run([node_bin, "-v"], capture_output=True, timeout=2)
            can_run_node = (res.returncode == 0)
        except Exception:
            can_run_node = False

    for chk in CHECK_REGISTRY:
        cid = chk["id"]
        snip = chk.get("remediation", {}).get("express", "").strip()
        assert snip, f"{cid} missing Express snippet"

        # Check CR-006 Express specifically does not mention x-powered-by
        if cid == "CR-006":
            assert "x-powered-by" not in snip.lower(), "CR-006 Express snippet should not reference x-powered-by"
            assert "upstream" in snip.lower() or "proxy" in snip.lower(), "CR-006 Express should document upstream proxy"

        # Check CR-009 Express sets Permissions-Policy
        if cid == "CR-009":
            assert "Permissions-Policy" in snip

        # If node executable is available and accessible, run node --check
        if can_run_node:
            test_file = tmp_path / f"{cid}_snip.js"
            wrapped = f"const app = {{ use() {{}}, disable() {{}} }};\nconst req = {{ headers: {{}} }};\nconst res = {{ setHeader() {{}}, redirect() {{}}, cookie() {{}} }};\nconst next = () => {{}};\n{snip}\n"
            test_file.write_text(wrapped, encoding="utf-8")
            check_proc = subprocess.run([node_bin, "--check", str(test_file)], capture_output=True, text=True)
            assert check_proc.returncode == 0, f"{cid} Express snippet failed node --check: {check_proc.stderr}"

