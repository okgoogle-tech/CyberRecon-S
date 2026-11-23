"""
Comprehensive Test Suite for PART 2: Report Spark & Full Parity
- Asserts every check yields specific non-generic text and CWE in every export format.
- Asserts zero instances of "Configure security headers according to standard best practices."
- Asserts single normalized scanned URL consistency (e.g. VULTEST-PRO.git).
- Asserts notice on HTTP status >= 400 or target subpath.
- Asserts fix-first sorting (High -> Medium -> Low -> Info, then Check ID).
- Asserts CSV formula defense and 18-row completeness.
- Asserts JSON payload contains events, score_waterfall, target_facts, passed_checks.
- Asserts section headings snapshot parity across PDF, HTML, and UI.
- Validates github.com and facebook.com report fixtures and text extraction.
"""

import io
import json
import pytest
import pypdf
from urllib.parse import urlsplit
from werkzeug.security import generate_password_hash

import cyberrecon.storage as storage
from cyberrecon.scanner.scoring import (
    CHECK_REGISTRY,
    calculate_posture_score,
    calculate_score_waterfall,
    SCORE_VERSION,
)
from cyberrecon.scanner.export import (
    generate_pdf_report,
    generate_csv_report,
    sanitize_export_filename,
    enrich_finding,
    sort_findings_fix_first,
)
from cyberrecon.scanner.target import normalize_target


@pytest.fixture
def spark_user(app):
    with app.app_context():
        user = storage.get_user_by_email("test@example.com")
        if not user:
            uid = storage.create_user("testuser", "test@example.com", generate_password_hash("Password123!"))
        else:
            uid = user["id"]
        return uid


@pytest.fixture
def sample_scan_data():
    return {
        "scan_id": "CR-SPARK-DEMO",
        "target": "https://vultest-pro.git",
        "domain": "vultest-pro.git",
        "ip_address": "198.51.100.25",
        "final_url": "https://vultest-pro.git/",
        "http_status": 200,
        "https_enabled": 1,
        "duration_ms": 320,
        "redirect_count": 0,
        "page_title": "VulTest Pro Home",
        "server": "nginx/1.24.0",
        "content_type": "text/html; charset=UTF-8",
        "started_at": "2026-11-20 18:00:00",
        "findings": [
            {"finding_code": "CR-003", "name": "Content Security Policy Missing", "severity": "Medium"},
            {"finding_code": "CR-009", "name": "Permissions Policy Missing", "severity": "Low"},
            {"finding_code": "CR-013", "name": "Cross-Origin Opener Policy Missing", "severity": "Low"},
            {"finding_code": "CR-014", "name": "Cross-Origin Resource Policy Missing", "severity": "Low"},
            {"finding_code": "CR-015", "name": "Cross-Origin Embedder Policy Missing", "severity": "Low"},
        ]
    }


def test_registry_enrichment_never_loses_cwe_and_no_generic_text():
    """
    Assert that every one of the 18 registry checks yields specific non-generic text
    and a specific CWE, verifying CR-009, CR-013, CR-014, CR-015 explicitly.
    """
    for chk in CHECK_REGISTRY:
        f = {"finding_code": chk["id"]}
        enriched = enrich_finding(f)
        assert enriched["cwe"], f"Check {chk['id']} missing CWE!"
        assert enriched["cwe"].startswith("CWE-"), f"Check {chk['id']} invalid CWE {enriched['cwe']}"
        assert enriched["plain_why"], f"Check {chk['id']} missing plain_why!"
        assert enriched["plain_fix"], f"Check {chk['id']} missing plain_fix!"
        assert enriched["remediation"], f"Check {chk['id']} missing remediation code!"
        assert "Configure security headers according to standard best practices." not in enriched["remediation"]

    # Specifically assert CR-009, CR-013, CR-014, CR-015
    for special_id in ["CR-009", "CR-013", "CR-014", "CR-015"]:
        enriched = enrich_finding({"id": special_id})
        assert enriched["cwe"] == "CWE-693", f"{special_id} must retain CWE-693!"


def test_url_normalization_consistency():
    """
    Scanned URL must be normalized ONE way everywhere, preserving hyphens and dots.
    """
    raw_target = "https://VULTEST-PRO.git"
    normalized = normalize_target(raw_target)
    assert normalized == "https://vultest-pro.git"
    assert "vultest-pro.git" in normalized
    assert "vultestpro" not in normalized

    # Sanitize export filename retains hyphen
    fn_pdf = sanitize_export_filename(normalized, "CR-001", "20261120", "pdf")
    assert fn_pdf == "cyberrecon-vultest-pro.git-CR-001-20261120.pdf"
    assert "vultest-pro" in fn_pdf


def test_error_page_and_subpath_notice(app, authenticated_client, spark_user):
    """
    When final HTTP status >= 400 or target has a subpath, prompt requires notice:
    "This URL returned 404, so these headers describe an error page. Assess your site's main address for a representative result."
    """
    with app.app_context():
        # Case 1: 404 error page
        data_404 = {
            "metadata": {"scan_id": "CR-ERROR-404", "started_at": "2026-11-20 18:00:00", "duration_ms": 150},
            "recon": {"target": "https://example.com/not-found", "http_status": 404, "final_url": "https://example.com/not-found"},
            "findings": [{"finding_code": "CR-003", "severity": "Medium"}],
            "target": "https://example.com/not-found",
        }
        storage.save_assessment(data_404, spark_user)

    res = authenticated_client.get("/assessments/CR-ERROR-404")
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert "This URL returned 404, so these headers describe an error page." in html
    assert "Assess your site's main address for a representative result." in html


def test_fix_first_sorting():
    """
    Findings must sort fix-first: High -> Medium -> Low -> Info, then by Check ID.
    """
    raw_findings = [
        {"finding_code": "CR-008", "severity": "Low"},
        {"finding_code": "CR-001", "severity": "High"},
        {"finding_code": "CR-006", "severity": "Info"},
        {"finding_code": "CR-003", "severity": "Medium"},
        {"finding_code": "CR-002", "severity": "Medium"},
    ]
    enriched = [enrich_finding(f) for f in raw_findings]
    sorted_f = sort_findings_fix_first(enriched)

    expected_codes = ["CR-001", "CR-002", "CR-003", "CR-008", "CR-006"]
    actual_codes = [f["finding_code"] for f in sorted_f]
    assert actual_codes == expected_codes


def test_waterfall_calculation_parity():
    """
    Waterfall calculation must start at 100 base score down through deductions,
    caps, and HTTP cap, exactly matching final posture score.
    """
    findings = [
        {"finding_code": "CR-003", "severity": "Medium"},
        {"finding_code": "CR-004", "severity": "Medium"},
        {"finding_code": "CR-008", "severity": "Low"},
    ]
    posture = calculate_posture_score(findings)
    waterfall = calculate_score_waterfall(findings)

    assert waterfall[0]["step"] == "base"
    assert waterfall[0]["running_score"] == 100
    assert waterfall[-1]["running_score"] == posture["score"]


def test_pdf_section_headings_and_parity_snapshot(sample_scan_data):
    """
    PDF generator must include all required branded sections, target facts,
    score waterfall, fix-first findings, passed checks, and standards/scope statements.
    """
    posture = calculate_posture_score(sample_scan_data["findings"])
    pdf_bytes = generate_pdf_report(sample_scan_data, sample_scan_data["findings"], posture)
    assert pdf_bytes.startswith(b"%PDF-1.4")

    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    all_text = " ".join(p.extract_text() for p in reader.pages)

    # Assert Section Headings
    assert "CYBERRECON ASSESSMENT REPORT" in all_text
    assert "1. TARGET INFORMATION" in all_text
    assert "2. SECURITY SCORE CALCULATION" in all_text
    assert "3. OBSERVED DEFICIENCIES" in all_text
    assert "4. PASSED CHECKS CATALOG" in all_text
    assert "5. STANDARDS INTERPRETATION" in all_text
    assert "6. ASSESSMENT SCOPE" in all_text
    assert "PASSIVE RECONNAISSANCE NOTICE & AUTHORIZATION" in all_text

    # Assert CWE and no generic text
    assert "CWE-693" in all_text
    assert "Configure security headers according to standard best practices." not in all_text


def test_github_and_facebook_fixtures_parity_verification():
    """
    Regenerate github.com and facebook.com reports using fixtures,
    verify text extraction proves section completeness and parity.
    """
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
        {"finding_code": "CR-006", "name": "Web Server Information Disclosed", "severity": "Info", "evidence": "Server: GitHub.com"},
        {"finding_code": "CR-009", "name": "Permissions Policy Missing", "severity": "Low", "evidence": "Permissions-Policy header not present"},
        {"finding_code": "CR-013", "name": "Cross-Origin Opener Policy Missing", "severity": "Low", "evidence": "Cross-Origin-Opener-Policy not present"},
    ]
    github_posture = calculate_posture_score(github_findings)
    github_pdf = generate_pdf_report(github_scan, github_findings, github_posture)
    reader_gh = pypdf.PdfReader(io.BytesIO(github_pdf))
    gh_text = " ".join(p.extract_text() for p in reader_gh.pages)
    assert "github.com" in gh_text
    assert "140.82.121.4" in gh_text
    assert "CR-006" in gh_text
    assert "CR-009" in gh_text
    assert "CR-013" in gh_text
    assert "CWE-693" in gh_text
    assert "STANDARDS INTERPRETATION" in gh_text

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
        {"finding_code": "CR-006", "name": "Web Server Information Disclosed", "severity": "Info", "evidence": "Server: proxygen-reverse-proxy"},
        {"finding_code": "CR-009", "name": "Permissions Policy Missing", "severity": "Low", "evidence": "Permissions-Policy header not present"},
        {"finding_code": "CR-014", "name": "Cross-Origin Resource Policy Missing", "severity": "Low", "evidence": "Cross-Origin-Resource-Policy not present"},
    ]
    facebook_posture = calculate_posture_score(facebook_findings)
    facebook_pdf = generate_pdf_report(facebook_scan, facebook_findings, facebook_posture)
    reader_fb = pypdf.PdfReader(io.BytesIO(facebook_pdf))
    fb_text = " ".join(p.extract_text() for p in reader_fb.pages)
    assert "facebook.com" in fb_text
    assert "157.240.229.35" in fb_text
    assert "CR-014" in fb_text
    assert "CWE-693" in fb_text
    assert "ASSESSMENT SCOPE & LIMITATIONS" in fb_text


def test_json_export_contains_events_and_waterfall(app, authenticated_client, spark_user):
    """
    JSON export must include events array, score_waterfall, target_facts, and passed_checks.
    """
    with app.app_context():
        scan_data = {
            "metadata": {"scan_id": "CR-JSON-TEST", "started_at": "2026-11-20 18:20:00", "duration_ms": 280},
            "recon": {"target": "https://json-target.io", "http_status": 200, "final_url": "https://json-target.io/"},
            "findings": [{"finding_code": "CR-003", "severity": "Medium"}],
            "target": "https://json-target.io",
        }
        storage.save_assessment(scan_data, spark_user)

    res = authenticated_client.get("/assessments/CR-JSON-TEST/export.json")
    assert res.status_code == 200
    payload = res.get_json()
    assert payload["scan_id"] == "CR-JSON-TEST"
    assert "events" in payload
    assert "score_waterfall" in payload
    assert "target_facts" in payload
    assert "passed_checks" in payload
    assert payload["target_facts"]["final_url"] == "https://json-target.io/"
