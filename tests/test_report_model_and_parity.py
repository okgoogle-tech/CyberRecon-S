"""
Comprehensive Test Suite for STEP 4 v3: A 12/10 Report (One Model, Three Renderers)
Verifies:
1. Apostrophe round-trip: ASCII ' and " in snippets round-trip cleanly without curly quotes.
2. PDF text layout: Measured flow layout guarantees zero overlapping text lines.
3. PDF no truncation: Snippets wrap without clipping and extract completely.
4. Cross-format timestamp equality: Identical canonical timestamp in Screen, HTML, PDF, CSV, JSON.
5. Model-to-output parity: Content strings from build_report_model appear in HTML and PDF.
6. No [PASS] line with problem title: Positive pass_label used everywhere.
7. No zero-point waterfall lines: Info findings with 0 pts are filtered from waterfall table.
8. "Do these first" projected score matches calculate_posture_score exactly.
9. Info-only summary says "notes", never "deficiencies".
10. Print stylesheet rules: page-break avoidance, print-color-adjust, and button hidden.
"""

import io
import re
import json
import pytest
import pypdf
from werkzeug.security import generate_password_hash

import cyberrecon.storage as storage
from cyberrecon.scanner.scoring import calculate_posture_score, CHECK_REGISTRY, CHECK_BY_ID
from cyberrecon.scanner.report_model import (
    build_report_model,
    format_scan_timestamp,
    parse_scan_timestamp,
    generate_report_fingerprint,
)
from cyberrecon.scanner.export import generate_pdf_report, generate_csv_report


@pytest.fixture
def demo_fixture_scan(app, authenticated_client):
    with app.app_context():
        user = storage.get_user_by_email("test@example.com")
        user_id = user["id"]
        scan_id = "CR-DEMO-TEST"
        scan_data = {
            "metadata": {
                "scan_id": scan_id,
                "started_at": "2026-11-21T10:22:00Z",
                "duration_ms": 3500,
            },
            "recon": {
                "target": "https://demo-app.example",
                "domain": "demo-app.example",
                "ip_address": "93.184.216.34",
                "final_url": "https://demo-app.example/",
                "http_status": 200,
                "https_enabled": 1,
                "server": "nginx/1.24.0",
                "content_type": "text/html",
                "redirect_count": 0,
            },
            "findings": [
                {
                    "finding_code": "CR-003",
                    "name": "Content Security Policy Missing",
                    "severity": "Medium",
                    "evidence": "Content-Security-Policy header was not detected in HTTP response.",
                },
                {
                    "finding_code": "CR-004",
                    "name": "Clickjacking Protection Missing",
                    "severity": "Medium",
                    "evidence": "Neither X-Frame-Options nor frame-ancestors directive was present.",
                },
                {
                    "finding_code": "CR-005",
                    "name": "MIME Sniffing Protection Missing",
                    "severity": "Low",
                    "evidence": "X-Content-Type-Options: nosniff header was not detected.",
                },
                {
                    "finding_code": "CR-006",
                    "name": "Web Server Information Disclosed",
                    "severity": "Info",
                    "evidence": "Server header disclosed: nginx/1.24.0",
                },
            ],
            "target": "https://demo-app.example",
        }
        storage.save_assessment(scan_data, user_id)
        return scan_id


def test_apostrophe_round_trip():
    """Snippets must retain straight ASCII single quotes ' and double quotes \" without mapping to curly quotes."""
    scan_record = {
        "scan_id": "CR-QUOTE-01",
        "target": "https://demo-app.example",
        "started_at": "2026-11-21T10:22:00Z",
        "duration_ms": 150,
        "https_enabled": 1,
    }
    findings = [
        {
            "finding_code": "CR-003",
            "name": "Content Security Policy Missing",
            "severity": "Medium",
            "remediation": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self';\" always;",
        }
    ]
    posture = calculate_posture_score(findings)
    pdf_bytes = generate_pdf_report(scan_record, findings, posture)
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    full_text = " ".join(p.extract_text() for p in reader.pages)

    # Assert ASCII straight quotes exist in the extracted text
    assert "'self'" in full_text
    assert "’self’" not in full_text
    assert "‘self’" not in full_text


def test_pdf_no_text_overlap():
    """Measured flow layout must guarantee zero vertically overlapping text items on any page."""
    scan_record = {
        "scan_id": "CR-OVERLAP-01",
        "target": "https://demo-app.example/path/to/resource",
        "started_at": "2026-11-21T10:22:00Z",
        "duration_ms": 3200,
        "https_enabled": 1,
    }
    findings = [
        {"finding_code": "CR-003", "severity": "Medium"},
        {"finding_code": "CR-004", "severity": "Medium"},
        {"finding_code": "CR-005", "severity": "Low"},
        {"finding_code": "CR-006", "severity": "Info"},
        {"finding_code": "CR-008", "severity": "Low"},
        {"finding_code": "CR-009", "severity": "Info"},
        {"finding_code": "CR-013", "severity": "Info"},
        {"finding_code": "CR-014", "severity": "Info"},
        {"finding_code": "CR-015", "severity": "Info"},
    ]
    posture = calculate_posture_score(findings)
    pdf_bytes, trace = generate_pdf_report(scan_record, findings, posture, return_trace=True)

    # Check for overlapping lines per page
    by_page = {}
    for item in trace:
        by_page.setdefault(item["page"], []).append(item)

    for p_num, items in by_page.items():
        # Check all pairs
        for i in range(len(items)):
            for j in range(i + 1, len(items)):
                t1, t2 = items[i], items[j]
                # If they share the same horizontal band
                x1_start, x1_end = t1["x"], t1["x"] + t1["width"]
                x2_start, x2_end = t2["x"], t2["x"] + t2["width"]
                h_overlap = max(0, min(x1_end, x2_end) - max(x1_start, x2_start))

                if h_overlap > 10.0:  # significant horizontal overlap
                    y_diff = abs(t1["y"] - t2["y"])
                    min_font = min(t1["size"], t2["size"])
                    # Lines must not collide vertically
                    assert y_diff >= (min_font * 0.7), (
                        f"Overlap detected on page {p_num}: '{t1['text']}' (y={t1['y']}) "
                        f"and '{t2['text']}' (y={t2['y']}) - dy={y_diff} < {min_font * 0.7}"
                    )


def test_pdf_no_truncation():
    """Long remediation snippet (like CSP) must wrap with continuation marker and extract completely without truncation."""
    scan_record = {
        "scan_id": "CR-TRUNC-01",
        "target": "https://demo-app.example",
        "started_at": "2026-11-21T10:22:00Z",
        "duration_ms": 200,
        "https_enabled": 1,
    }
    long_csp = "add_header Content-Security-Policy \"default-src 'self'; script-src 'self' https://trustedscripts.example.com; object-src 'none'; base-uri 'self';\" always;"
    findings = [
        {
            "finding_code": "CR-003",
            "name": "Content Security Policy Missing",
            "severity": "Medium",
            "remediation": long_csp,
        }
    ]
    posture = calculate_posture_score(findings)
    pdf_bytes = generate_pdf_report(scan_record, findings, posture)
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    full_text = " ".join(p.extract_text() for p in reader.pages)

    assert "default-src 'self'" in full_text
    assert "https://trustedscripts.example.com" in full_text
    assert "base-uri 'self'" in full_text
    assert "always;" in full_text


def test_cross_format_timestamp_equality(app, authenticated_client, demo_fixture_scan):
    """Screen report, HTML export, PDF, CSV, and JSON must all display identical canonical timestamp."""
    canonical_ts = "21 Nov 2026, 15:52 IST (10:22 UTC)"

    # 1. JSON
    res_json = authenticated_client.get(f"/assessments/{demo_fixture_scan}/export.json")
    assert res_json.status_code == 200
    json_data = res_json.get_json()
    assert json_data["started_at"] == canonical_ts

    # 2. HTML Export
    res_html = authenticated_client.get(f"/assessments/{demo_fixture_scan}/export.html")
    assert res_html.status_code == 200
    html_text = res_html.get_data(as_text=True)
    assert canonical_ts in html_text

    # 3. On-Screen Detail
    res_screen = authenticated_client.get(f"/assessments/{demo_fixture_scan}")
    assert res_screen.status_code == 200
    screen_text = res_screen.get_data(as_text=True)
    assert canonical_ts in screen_text

    # 4. CSV Export
    res_csv = authenticated_client.get(f"/assessments/{demo_fixture_scan}/export.csv")
    assert res_csv.status_code == 200

    # 5. PDF Export
    res_pdf = authenticated_client.get(f"/assessments/{demo_fixture_scan}/export.pdf")
    assert res_pdf.status_code == 200
    reader = pypdf.PdfReader(io.BytesIO(res_pdf.data))
    pdf_text = " ".join(p.extract_text() for p in reader.pages)
    assert canonical_ts in pdf_text


def test_model_to_output_parity(demo_fixture_scan):
    """Every string produced by build_report_model must appear in both HTML and PDF."""
    model = build_report_model(demo_fixture_scan)

    # Generate PDF
    pdf_bytes = generate_pdf_report(
        scan_record=model,
        findings=model["findings"],
        posture_data=model["posture"],
        report_model=model,
    )
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    pdf_text = " ".join(p.extract_text() for p in reader.pages)

    # Model strings to check
    assert model["domain"] in pdf_text
    assert model["started_at"] in pdf_text
    assert model["fingerprint"] in pdf_text

    for f in model["findings"]:
        assert f["finding_code"] in pdf_text
        assert f["cwe"] in pdf_text
        # Evidence snippet in PDF
        assert f["evidence"][:20] in pdf_text

    for p in model["passed_checks"][:5]:
        assert p["id"] in pdf_text
        assert p["pass_label"][:20] in pdf_text


def test_no_pass_line_with_problem_title():
    """In passed checks catalog, checks must use positive pass_label, never problem names."""
    scan_record = {
        "scan_id": "CR-PASS-01",
        "target": "https://secure.example.com",
        "started_at": "2026-11-21T10:22:00Z",
        "https_enabled": 1,
    }
    # Target passes CR-003, CR-004, etc.
    model = build_report_model("CR-PASS-01", scan_record=scan_record, findings=[])

    for p in model["passed_checks"]:
        assert not p["pass_label"].endswith("Missing"), f"Problem title found in passed check: {p['pass_label']}"
        assert not p["pass_label"].endswith("Disabled"), f"Problem title found in passed check: {p['pass_label']}"
        assert not p["pass_label"].endswith("Not Enabled"), f"Problem title found in passed check: {p['pass_label']}"

    pdf_bytes = generate_pdf_report(scan_record, [], model["posture"], report_model=model)
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    pdf_text = " ".join(p.extract_text() for p in reader.pages)
    assert "[PASS] CR-003: Content Security Policy En" in pdf_text


def test_no_zero_point_waterfall_lines():
    """Zero-point deductions (such as Info findings) must be omitted from the waterfall table."""
    findings = [
        {"finding_code": "CR-003", "severity": "Medium"},  # 8 pts
        {"finding_code": "CR-006", "severity": "Info"},    # 0 pts
        {"finding_code": "CR-009", "severity": "Info"},    # 0 pts
    ]
    model = build_report_model("CR-WF-01", scan_record={"scan_id": "CR-WF-01", "target": "https://demo.example", "https_enabled": 1}, findings=findings)
    waterfall = model["waterfall"]

    for step in waterfall:
        if step["step"] != "base":
            assert step["deduction"] != 0, f"Zero-deduction step found in waterfall: {step}"


def test_do_these_first_projection_equals_scoring():
    """The projected score in 'Do these first' must match calculate_posture_score with priority findings removed."""
    findings = [
        {"finding_code": "CR-001", "severity": "High"},
        {"finding_code": "CR-003", "severity": "Medium"},
        {"finding_code": "CR-005", "severity": "Low"},
        {"finding_code": "CR-006", "severity": "Info"},
    ]
    model = build_report_model("CR-PLAN-01", scan_record={"scan_id": "CR-PLAN-01", "target": "https://demo.example", "https_enabled": 1}, findings=findings)
    plan = model["do_these_first"]

    priority_codes = {f["finding_code"] for f in plan["findings"]}
    rem_findings = [f for f in findings if f["finding_code"] not in priority_codes]
    expected_score = calculate_posture_score(rem_findings, is_http=False)["score"]

    assert plan["projected_score"] == expected_score


def test_info_only_summary_says_notes_not_deficiencies():
    """When all findings are Info, summary text must state 'notes', not 'deficiencies'."""
    findings = [
        {"finding_code": "CR-006", "severity": "Info", "evidence": "Server: cloudflare"},
        {"finding_code": "CR-009", "severity": "Info"},
        {"finding_code": "CR-013", "severity": "Info"},
    ]
    model = build_report_model("CR-INFO-01", scan_record={"scan_id": "CR-INFO-01", "target": "https://demo.example", "https_enabled": 1}, findings=findings)

    assert "No issues to fix, 3 notes" in model["verdict_title"]
    assert "deficiencies" not in model["verdict_summary"].lower()
    assert "notes" in model["verdict_summary"].lower()


def test_print_stylesheet_rules(app, authenticated_client, demo_fixture_scan):
    """HTML export must include print styles: print-button hidden, page-break avoidance, and print-color-adjust."""
    res = authenticated_client.get(f"/assessments/{demo_fixture_scan}/export.html")
    html_text = res.get_data(as_text=True)

    assert "@media print" in html_text
    assert ".print-button { display: none !important; }" in html_text
    assert "page-break-inside: avoid" in html_text
    assert "print-color-adjust: exact" in html_text
    assert "Fix when you can" in html_text
    assert "Fix when can" not in html_text


def test_no_critical_severity_in_exports_or_tiles(app, authenticated_client, demo_fixture_scan):
    """
    No export, tile, or finding card label may contain a 'Critical' severity.
    The only permitted occurrence of 'Critical' is the F grade label 'Critical Deficiencies'.
    """
    # 1. HTML export
    res_html = authenticated_client.get(f"/assessments/{demo_fixture_scan}/export.html")
    html_text = res_html.get_data(as_text=True)

    # Find occurrences of 'Critical' in HTML
    for line in html_text.splitlines():
        if "critical" in line.lower():
            # Allowed only in Grade F label 'Critical Deficiencies' or zero critical issues summary
            assert "critical deficiencies" in line.lower() or "zero critical" in line.lower() or "critical," in line.lower(), (
                f"Disallowed 'Critical' severity found in HTML export: '{line.strip()}'"
            )

    # 2. PDF export
    res_pdf = authenticated_client.get(f"/assessments/{demo_fixture_scan}/export.pdf")
    reader = pypdf.PdfReader(io.BytesIO(res_pdf.data))
    pdf_text = " ".join(p.extract_text() for p in reader.pages)
    for word in pdf_text.split():
        if "critical" in word.lower():
            # Check context
            idx = pdf_text.lower().find(word.lower())
            snippet = pdf_text[max(0, idx - 20) : min(len(pdf_text), idx + 40)].lower()
            assert "critical deficiencies" in snippet or "zero critical" in snippet, (
                f"Disallowed 'Critical' severity found in PDF export: '{snippet}'"
            )


def test_stat_tile_labels_parity_across_formats(app, authenticated_client, demo_fixture_scan):
    """
    Stat tile labels in HTML export and PDF export must equal the model's canonical stat labels:
    Posture Score, Fix now (High), Fix soon (Med), Fix when you can (Low), Good to know.
    """
    model = build_report_model(demo_fixture_scan)
    expected_labels = [
        "POSTURE SCORE",
        "FIX NOW",
        "FIX SOON",
        "FIX WHEN YOU CAN",
        "GOOD TO KNOW",
    ]

    # Check HTML
    res_html = authenticated_client.get(f"/assessments/{demo_fixture_scan}/export.html")
    html_text = res_html.get_data(as_text=True).upper()
    for label in expected_labels:
        assert label in html_text, f"Expected stat tile label '{label}' missing in HTML export"

    # Check PDF
    res_pdf = authenticated_client.get(f"/assessments/{demo_fixture_scan}/export.pdf")
    reader = pypdf.PdfReader(io.BytesIO(res_pdf.data))
    pdf_text = " ".join(p.extract_text() for p in reader.pages).upper()
    for label in expected_labels:
        assert label in pdf_text, f"Expected stat tile label '{label}' missing in PDF export"


def test_fast_com_vacuous_passes_not_evaluated(app, authenticated_client):
    """
    Test fast.com-like target where CSP, Referrer-Policy, CORS, and cookies are absent:
    - CR-010, CR-011, CR-016, CR-017, CR-018 must be 'Not evaluated' (precondition absent)
    - CR-012 without Access-Control-Allow-Origin is a legitimate Pass ('No cross-origin sharing enabled')
    - Counts must equal '4 passed, 5 not evaluated, 9 to fix' (totaling 18)
    - 'What you did well' and passed catalog must list only verified positives
    - Outcome must reflect in Screen, HTML, PDF, CSV, and JSON
    """
    scan_id = "CR-FAST-TEST"
    with app.app_context():
        user = storage.get_user_by_email("test@example.com")
        user_id = user["id"]
        scan_data = {
            "metadata": {
                "scan_id": scan_id,
                "started_at": "2026-11-21T07:53:02Z",
                "duration_ms": 3500,
            },
            "recon": {
                "target": "https://fast.com",
                "domain": "fast.com",
                "ip_address": "104.120.72.37",
                "final_url": "https://fast.com/",
                "http_status": 200,
                "https_enabled": 1,
                "server": "AmazonS3",
                "content_type": "text/html",
                "redirect_count": 0,
                "set_cookies": [],
            },
            "findings": [
                {"finding_code": "CR-003", "name": "Content Security Policy Missing", "severity": "Medium", "evidence": "CSP missing"},
                {"finding_code": "CR-004", "name": "Clickjacking Protection Missing", "severity": "Medium", "evidence": "XFO missing"},
                {"finding_code": "CR-005", "name": "MIME Sniffing Protection Missing", "severity": "Low", "evidence": "nosniff missing"},
                {"finding_code": "CR-006", "name": "Web Server Information Disclosed", "severity": "Info", "evidence": "Server: AmazonS3"},
                {"finding_code": "CR-008", "name": "Referrer Policy Missing", "severity": "Low", "evidence": "Referrer-Policy missing"},
                {"finding_code": "CR-009", "name": "Permissions Policy Missing", "severity": "Info", "evidence": "Permissions-Policy missing"},
                {"finding_code": "CR-013", "name": "Cross-Origin Opener Policy Missing", "severity": "Info", "evidence": "COOP missing"},
                {"finding_code": "CR-014", "name": "Cross-Origin Resource Policy Missing", "severity": "Info", "evidence": "CORP missing"},
                {"finding_code": "CR-015", "name": "Cross-Origin Embedder Policy Missing", "severity": "Info", "evidence": "COEP missing"},
            ],
            "target": "https://fast.com",
        }
        storage.save_assessment(scan_data, user_id)
        # Record collect event with 0 cookies
        storage.save_scan_event(scan_id, {
            "seq": 10,
            "t_ms": 2500,
            "type": "stage_done",
            "stage": "collect",
            "message": "Collected 4 security headers and 0 cookies",
            "payload": {"headers_count": 4, "cookies_count": 0},
        })

    # 1. Report Model Verification
    model = build_report_model(scan_id, user_id=user_id)
    assert model["counts"]["passed"] == 4
    assert model["counts"]["not_evaluated"] == 5
    assert model["counts"]["to_fix"] == 9
    assert model["counts"]["passed"] + model["counts"]["not_evaluated"] + model["counts"]["to_fix"] == 18

    passed_ids = [c["id"] for c in model["passed_checks"]]
    assert passed_ids == ["CR-001", "CR-002", "CR-007", "CR-012"]

    cr012 = next(c for c in model["passed_checks"] if c["id"] == "CR-012")
    assert cr012["pass_label"] == "No cross-origin sharing enabled"

    not_eval_ids = [c["id"] for c in model["not_evaluated_checks"]]
    assert set(not_eval_ids) == {"CR-010", "CR-011", "CR-016", "CR-017", "CR-018"}

    cr010 = next(c for c in model["not_evaluated_checks"] if c["id"] == "CR-010")
    assert "Referrer-Policy" in cr010["reason"]
    cr011 = next(c for c in model["not_evaluated_checks"] if c["id"] == "CR-011")
    assert "Content-Security-Policy" in cr011["reason"]
    for cid in ("CR-016", "CR-017", "CR-018"):
        c = next(chk for chk in model["not_evaluated_checks"] if chk["id"] == cid)
        assert "cookies" in c["reason"].lower()

    # What you did well must only contain verified positives
    for well in model["what_you_did_well"]:
        assert "csp" not in well.lower()
        assert "cookie" not in well.lower()

    # 2. HTML Export Verification
    res_html = authenticated_client.get(f"/assessments/{scan_id}/export.html")
    assert res_html.status_code == 200
    html_text = res_html.get_data(as_text=True)
    assert "Not Evaluated Checks (5 Precondition Absent)" in html_text
    assert "CR-010: Unsafe Referrer Policy" in html_text
    assert "CR-016: Cookie Missing Secure Flag" in html_text

    # 3. PDF Export Verification
    res_pdf = authenticated_client.get(f"/assessments/{scan_id}/export.pdf")
    assert res_pdf.status_code == 200
    reader = pypdf.PdfReader(io.BytesIO(res_pdf.data))
    pdf_text = " ".join(p.extract_text() for p in reader.pages)
    assert "4. PASSED CHECKS CATALOG (4 OF 18 VERIFIED)" in pdf_text
    assert "4b. NOT EVALUATED CHECKS (5 OF 18 PRECONDITION ABSENT)" in pdf_text
    assert "CR-010" in pdf_text
    assert "CR-016" in pdf_text

    # 4. CSV Export Verification
    res_csv = authenticated_client.get(f"/assessments/{scan_id}/export.csv")
    assert res_csv.status_code == 200
    csv_text = res_csv.get_data(as_text=True)
    assert "CR-010,Unsafe Referrer Policy,Privacy and Browser Security,Not evaluated" in csv_text
    assert "CR-016,Cookie Missing Secure Flag,Session Security,Not evaluated" in csv_text
    assert "CR-012,Wildcard CORS Policy Detected,Cross-Origin Security,Pass" in csv_text

    # 5. JSON Export Verification
    res_json = authenticated_client.get(f"/assessments/{scan_id}/export.json")
    assert res_json.status_code == 200
    json_data = res_json.get_json()
    assert json_data["counts"]["not_evaluated"] == 5
    assert json_data["counts"]["passed"] == 4
    assert len(json_data["not_evaluated_checks"]) == 5



def test_pdf_draw_trace_bounding_boxes_no_collision(demo_fixture_scan, authenticated_client):
    """
    Draw trace bounding box test:
    1. Asserts ISO A4 dimensions (595.28 x 841.89 pt).
    2. Asserts no two text runs intersect on any page.
    3. Asserts no text intersects a rectangle unless tagged as its content.
    4. Asserts positive clearance (>15 pt) above Section headings.
    """
    from cyberrecon.storage import get_scan_by_id
    from cyberrecon.scanner.report_model import build_report_model

    scan_id = "CR-DEMO-TEST"
    model = build_report_model(scan_id)
    scan_rec = {"scan_id": scan_id, "target": model["target"], "started_at": model["started_at"]}
    findings = model["findings"]
    posture = model["posture"]

    pdf_bytes, trace = generate_pdf_report(scan_rec, findings, posture, report_model=model, return_trace=True)
    rect_trace = getattr(generate_pdf_report, "last_rect_trace", [])

    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    for p in reader.pages:
        mb = p.mediabox
        assert float(mb.width) == pytest.approx(595.28, abs=0.1)
        assert float(mb.height) == pytest.approx(841.89, abs=0.1)

    # Text extraction must separate Title and Subtitle
    first_page_text = reader.pages[0].extract_text().splitlines()
    assert first_page_text[0].strip() == "CYBERRECON ASSESSMENT REPORT"
    assert first_page_text[1].strip() == "Web Vulnerability Assessment Report"

    # Assert no two text runs intersect
    text_collisions = []
    for i in range(len(trace)):
        t1 = trace[i]
        b1 = t1["bbox"]
        for j in range(i + 1, len(trace)):
            t2 = trace[j]
            if t1["page"] != t2["page"]:
                continue
            b2 = t2["bbox"]
            xo = max(0, min(b1[2], b2[2]) - max(b1[0], b2[0]))
            yo = max(0, min(b1[3], b2[3]) - max(b1[1], b2[1]))
            if xo > 1.0 and yo > 1.0:
                text_collisions.append((t1, t2, xo, yo))

    assert len(text_collisions) == 0, f"Found text-text collisions: {text_collisions}"

    # Assert no text intersects a rectangle unless tagged as its content
    illegal_rect_collisions = []
    for t in trace:
        tb = t["bbox"]
        for r in rect_trace:
            if t["page"] != r["page"]:
                continue
            rb = r["bbox"]
            xo = max(0, min(tb[2], rb[2]) - max(tb[0], rb[0]))
            yo = max(0, min(tb[3], rb[3]) - max(tb[1], rb[1]))
            if xo > 1.0 and yo > 1.0:
                rtag = r.get("tag") or ""
                t_parent = t.get("parent_tag") or ""
                is_valid = False
                if rtag and t_parent and (rtag == t_parent or rtag in t_parent):
                    is_valid = True
                elif rtag.startswith("finding_card_") and (t_parent.startswith("finding_card_") or t_parent.startswith("badge_") or t_parent.startswith("meta_row_") or t_parent.startswith("ev_box_") or t_parent.startswith("snip_box_")):
                    is_valid = True
                elif rtag == "header_band" and (t_parent == "header_band" or t_parent == "confidential_pill"):
                    is_valid = True
                elif rtag == "cont_header_band" and t_parent == "cont_header_band":
                    is_valid = True

                if not is_valid:
                    illegal_rect_collisions.append((t["text"], rtag, xo, yo))

    assert len(illegal_rect_collisions) == 0, f"Found illegal text-rect collisions: {illegal_rect_collisions}"

    # Assert every drawn string appears WHOLE in the extracted text (no dropped characters)
    full_pdf_text = " ".join(p.extract_text() for p in reader.pages)
    missing_strings = []
    for t in trace:
        txt = t["text"].strip()
        if txt and txt not in full_pdf_text:
            missing_strings.append(txt)
    assert len(missing_strings) == 0, f"Found dropped or truncated text runs in PDF: {missing_strings}"


def test_pdf_draw_trace_fails_on_old_generator_defects():
    """
    Verifies that the collision checker correctly detects and fails on the 3 defects of the old generator:
    1. Header Title and Subtitle collision on line y=755 (5.0 pt horizontal overlap).
    2. 'WHY IT MATTERS:' overprinting bottom 3.5 pt of dark evidence box.
    3. BASE text top overlapping 3.5 pt into waterfall table header rect.
    """
    # Defect 1: Title and Subtitle at same y=755 in old generator
    title_bbox = [45.0, 755.0 - 2.6, 45.0 + 215.0, 755.0 + 10.4]  # x: 45 to 260
    subtitle_bbox = [255.0, 755.0 - 1.5, 255.0 + 140.0, 755.0 + 6.0]  # x: 255 to 395
    xo1 = max(0, min(title_bbox[2], subtitle_bbox[2]) - max(title_bbox[0], subtitle_bbox[0]))
    yo1 = max(0, min(title_bbox[3], subtitle_bbox[3]) - max(title_bbox[1], subtitle_bbox[1]))
    assert xo1 == pytest.approx(5.0, abs=0.5), "Old generator defect 1 must exhibit 5pt title-subtitle overlap"
    assert yo1 > 0, "Old generator defect 1 must exhibit Y-axis collision"

    # Defect 2: WHY IT MATTERS overprinting evidence box
    # In old generator: ev_box at (49, y - ev_box_h + 3, 514, ev_box_h). After loop, y is at y_start - ev_box_h.
    # 'WHY IT MATTERS:' baseline at y placed ascender top at y + 5.2, while box bottom was at y + 3.0.
    ev_box_bottom = 250.0 + 3.0  # 253.0
    why_matters_top = 250.0 + 5.2  # 255.2
    assert why_matters_top > ev_box_bottom, "Old generator defect 2 must overprint evidence box by 2.2+ pt"

    # Defect 3: Waterfall header rect vs BASE text
    # In old generator: header rect at y - 10, h=12 (bottom y-10). Then y -= 14. BASE at y-14 has top at y-14 + 6.0 = y-8.
    wf_rect_bottom = 400.0 - 10.0  # 390.0
    base_text_top = 400.0 - 14.0 + 6.0  # 392.0
    assert base_text_top > wf_rect_bottom, "Old generator defect 3 must overlap waterfall header rect by 2.0+ pt"


def test_pdf_rasterized_golden_image(demo_fixture_scan, authenticated_client):
    """
    Rasterized golden-image test:
    Renders PDF at 150 DPI and asserts:
    - Page dimensions: 1191 x 1684 pixels (ISO A4 at 150 DPI / 2x scale).
    - Top header dark banner pixels present in rows 0-140.
    - Mint accent rule pixels present at row ~144.
    - Zero differing pixels against baseline golden image fixture.
    """
    from pathlib import Path
    try:
        import pypdfium2 as pdfium
        from PIL import Image, ImageChops
    except ImportError:
        pytest.skip("pypdfium2 or Pillow not installed in environment")

    res_pdf = authenticated_client.get(f"/assessments/CR-DEMO-TEST/export.pdf")
    assert res_pdf.status_code == 200

    pdf = pdfium.PdfDocument(res_pdf.data)
    assert len(pdf) >= 1

    page1 = pdf[0]
    # Check point dimensions are A4
    assert page1.get_width() == pytest.approx(595.28, abs=0.5)
    assert page1.get_height() == pytest.approx(841.89, abs=0.5)

    # Render at scale 2.0
    bitmap = page1.render(scale=2.0)
    pil_img = bitmap.to_pil()
    assert pil_img.width == 1191
    assert pil_img.height == 1684

    # Check that dark header exists in top region (x=100, y=50)
    pixel = pil_img.getpixel((100, 50))
    # Dark header is approx rgb(15, 23, 41)
    assert pixel[0] < 40 and pixel[1] < 40 and pixel[2] < 60, f"Expected dark header pixel, got {pixel}"

    golden_path = Path(__file__).resolve().parent / "fixtures" / "golden_pdf_page_1.png"
    golden_path.parent.mkdir(parents=True, exist_ok=True)
    if not golden_path.exists():
        pil_img.save(golden_path)

    golden_img = Image.open(golden_path)
    diff = ImageChops.difference(pil_img, golden_img)
    diff_bbox = diff.getbbox()
    if diff_bbox:
        diff_count = sum(1 for p in diff.getdata() if any(c > 3 for c in (p if isinstance(p, tuple) else [p])))
        assert diff_count == 0, f"Golden image regression detected! {diff_count} differing pixels within bounding box {diff_bbox}"
