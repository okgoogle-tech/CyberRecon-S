"""
Tests for Assessment Export Formats:
PDF, JSON, CSV, HTML
- Validates 200 OK and Content-Type for owner
- Validates 404 for unauthorized tenant
- Validates 302 redirect for anonymous visitor
- Validates CSV formula injection defense
- Validates filename pattern cyberrecon-<host>-<scanid>-<yyyymmdd>.<ext>
"""

import pytest
from werkzeug.security import generate_password_hash
import cyberrecon.storage as storage
from tests.test_dashboard_command_center import make_assessment_data


@pytest.fixture
def seeded_export_user(app):
    with app.app_context():
        user = storage.get_user_by_email("test@example.com")
        if not user:
            user_id = storage.create_user("testuser", "test@example.com", generate_password_hash("Password123!"))
        else:
            user_id = user["id"]

        data = make_assessment_data("CR-EXPORT-01", target="https://export-target.local")
        # Add finding with formula injection payload to test escaping
        data["findings"].append({
            "finding_code": "CR-099",
            "name": "=cmd|'/C calc'!A0",
            "category": "Testing",
            "severity": "Low",
            "status": "FAIL",
            "cwe": "CWE-123",
            "recommendation": "@SUM(1+1)",
        })
        storage.save_assessment(data, user_id)
        return user_id


def test_export_pdf_owner_success(app, authenticated_client, seeded_export_user):
    """Owner receives 200 OK, application/pdf, and formatted filename."""
    res = authenticated_client.get("/assessments/CR-EXPORT-01/export.pdf")
    assert res.status_code == 200
    assert res.headers["Content-Type"] == "application/pdf"
    assert "attachment; filename=\"cyberrecon-export-target.local-CR-EXPORT-01-" in res.headers["Content-Disposition"]
    assert res.headers["Content-Disposition"].endswith('.pdf"')
    assert res.data.startswith(b"%PDF-1.4")


def test_export_json_owner_success(app, authenticated_client, seeded_export_user):
    """Owner receives 200 OK, application/json, and valid payload."""
    res = authenticated_client.get("/assessments/CR-EXPORT-01/export.json")
    assert res.status_code == 200
    assert res.headers["Content-Type"] == "application/json"
    assert "attachment; filename=\"cyberrecon-export-target.local-CR-EXPORT-01-" in res.headers["Content-Disposition"]
    data = res.get_json()
    assert data["scan_id"] == "CR-EXPORT-01"
    assert "posture" in data
    assert "findings" in data


def test_export_csv_owner_success_and_formula_escape(app, authenticated_client, seeded_export_user):
    """Owner receives 200 OK, text/csv, proper headers, and formula injection escaping."""
    res = authenticated_client.get("/assessments/CR-EXPORT-01/export.csv")
    assert res.status_code == 200
    assert "text/csv" in res.headers["Content-Type"]
    assert "attachment; filename=\"cyberrecon-export-target.local-CR-EXPORT-01-" in res.headers["Content-Disposition"]

    csv_text = res.get_data(as_text=True)
    lines = [line.strip() for line in csv_text.splitlines() if line.strip()]
    header_line = lines[0]
    assert "Check ID" in header_line
    assert "Remediation Summary" in header_line

    # Check that formula payload =cmd was escaped with single quote
    assert "'=cmd" in csv_text
    assert "'@SUM" in csv_text


def test_export_html_owner_success(app, authenticated_client, seeded_export_user):
    """Owner receives 200 OK, text/html, and formatted filename."""
    res = authenticated_client.get("/assessments/CR-EXPORT-01/export.html")
    assert res.status_code == 200
    assert "text/html" in res.headers["Content-Type"]
    assert "attachment; filename=\"cyberrecon-export-target.local-CR-EXPORT-01-" in res.headers["Content-Disposition"]
    assert "CyberRecon" in res.get_data(as_text=True)


def test_export_unauthenticated_redirects(app, client, seeded_export_user):
    """Unauthenticated access to any export format redirects to login."""
    for fmt in ["pdf", "json", "csv", "html"]:
        res = client.get(f"/assessments/CR-EXPORT-01/export.{fmt}")
        assert res.status_code == 302
        assert "/login" in res.headers["Location"]


def test_export_tenant_isolation_returns_404(app, client, seeded_export_user):
    """A different user receives 404 when requesting another user's scan export."""
    with app.app_context():
        storage.create_user("attacker", "attacker@example.com", generate_password_hash("Password123!"))

    client.post("/login", data={"email": "attacker@example.com", "password": "Password123!"})
    for fmt in ["pdf", "json", "csv", "html"]:
        res = client.get(f"/assessments/CR-EXPORT-01/export.{fmt}")
        assert res.status_code == 404


# ==============================================================================
# PDF GENERATOR STRESS & VALIDATION TESTS (PYPDF)
# ==============================================================================

def test_pdf_stress_target_special_characters_and_pypdf_validation():
    """PDF generator must safely handle parens, backslashes, and non-ASCII in target/metadata."""
    import io
    import pypdf
    from cyberrecon.scanner.export import generate_pdf_report

    scan_record = {
        "scan_id": "CR-SPECIAL-01",
        "target": "https://test-host(with-parens)\\and/slashes.org/test?name=val\u00e9rie&lang=\u4e2d\u6587",
        "effective_scheme": "HTTPS",
        "started_at": "2026-11-19 22:30:00 UTC",
        "duration_ms": 142,
    }
    findings = [
        {
            "check_id": "CR-003",
            "name": "CSP Missing with (parens) and \\ backslash \\ in title",
            "severity": "Medium",
            "cwe": "CWE-693",
            "remediation": "Configure header Content-Security-Policy: default-src 'self' (trusted); script-src \\path\\to\\app;",
        }
    ]
    posture = {"score": 92, "grade": "A", "score_version": "v1.2-unencrypted-cap"}

    pdf_bytes = generate_pdf_report(scan_record, findings, posture)
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert pdf_bytes.endswith(b"%%EOF\n")

    # Validate with external pypdf parser
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    assert len(reader.pages) >= 1
    page1_text = reader.pages[0].extract_text()
    assert "CYBERRECON ASSESSMENT REPORT" in page1_text
    assert "CR-SPECIAL-01" in page1_text
    assert "CR-003" in page1_text


def test_pdf_18_findings_paginates_without_clipping_or_overflow():
    """An 18-finding report with long remediation text must paginate across 2+ pages and retain all findings."""
    import io
    import pypdf
    from cyberrecon.scanner.export import generate_pdf_report

    scan_record = {
        "scan_id": "CR-18-FINDINGS",
        "target": "https://enterprise-large-audit.example.com",
        "effective_scheme": "HTTPS",
        "started_at": "2026-11-19 22:35:00 UTC",
        "duration_ms": 480,
    }
    findings = []
    for i in range(1, 19):
        findings.append({
            "check_id": f"CR-{i:03d}",
            "name": f"Security Configuration Assessment Check #{i} Detailed Verification Profile",
            "severity": "High" if i <= 2 else ("Medium" if i <= 8 else "Low"),
            "cwe": f"CWE-{600 + i}",
            "remediation": (
                f"For check #{i}, apply strict server directives. Ensure upstream proxy forwards X-Forwarded headers "
                f"consistently, enforce TLS 1.3 termination ciphers, and implement automated header assertions in CI/CD pipeline."
            ),
        })

    posture = {"score": 38, "grade": "F", "score_version": "v1.2-unencrypted-cap"}

    pdf_bytes = generate_pdf_report(scan_record, findings, posture)
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))

    # Must paginate across multiple pages (at least 2 pages)
    assert len(reader.pages) >= 2, f"Expected 2+ pages, got {len(reader.pages)}"

    # All 18 findings must be extracted across the pages
    all_text = " ".join(p.extract_text() for p in reader.pages)
    for i in range(1, 19):
        assert f"CR-{i:03d}" in all_text, f"Missing finding CR-{i:03d} in paginated PDF output!"
    assert "PASSIVE RECONNAISSANCE NOTICE" in all_text


def test_pdf_very_long_hostnames_wrapped():
    """Very long hostnames must wrap gracefully without breaking PDF structure."""
    import io
    import pypdf
    from cyberrecon.scanner.export import generate_pdf_report

    long_target = "https://" + "a" * 80 + ".subdomain.enterprise-financial-infrastructure-node-992.internal.network.example.org:8443/api/v1"
    scan_record = {
        "scan_id": "CR-LONG-HOST",
        "target": long_target,
        "effective_scheme": "HTTPS",
        "started_at": "2026-11-19 22:40:00 UTC",
        "duration_ms": 220,
    }
    findings = [
        {
            "check_id": "CR-001",
            "name": "HTTPS Protocol Enforcement",
            "severity": "High",
            "cwe": "CWE-319",
            "remediation": "Redirect plain HTTP traffic immediately.",
        }
    ]
    posture = {"score": 80, "grade": "B", "score_version": "v1.2-unencrypted-cap"}

    pdf_bytes = generate_pdf_report(scan_record, findings, posture)
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    assert len(reader.pages) >= 1
    page_text = reader.pages[0].extract_text()
    assert "CR-LONG-HOST" in page_text
    assert "CR-001" in page_text


def test_pdf_empty_findings_report():
    """Clean assessment with 0 findings must produce a valid 1-page report stating no deficiencies."""
    import io
    import pypdf
    from cyberrecon.scanner.export import generate_pdf_report

    scan_record = {
        "scan_id": "CR-EMPTY-01",
        "target": "https://secure-baseline.example.com",
        "effective_scheme": "HTTPS",
        "started_at": "2026-11-19 22:45:00 UTC",
        "duration_ms": 110,
    }
    posture = {"score": 100, "grade": "A", "score_version": "v1.2-unencrypted-cap"}

    pdf_bytes = generate_pdf_report(scan_record, [], posture)
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    assert len(reader.pages) == 1
    page_text = reader.pages[0].extract_text()
    assert "CR-EMPTY-01" in page_text
    assert "No security deficiencies observed" in page_text
    assert "100/100" in page_text

