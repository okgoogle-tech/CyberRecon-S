"""
Test suite validating plain-HTTP target capping across dashboard,
monitored targets table, and recommended action projections.
Public plain-HTTP targets must never show a score above 69 (Grade D).
"""
import pytest
from cyberrecon.storage import (
    create_user,
    save_assessment,
    get_user_targets_summary,
    get_dashboard_analytics,
)
from cyberrecon.scanner.report_model import build_report_model
from cyberrecon.scanner.scoring import calculate_posture_score


def test_plain_http_target_capped_in_scoring():
    """calculate_posture_score strictly caps public plain HTTP targets at 69 (Grade D)."""
    # Even with zero other findings (only CR-001 High severity)
    findings = [{"finding_code": "CR-001", "severity": "High"}]
    # Without cap, 100 - 20 = 80 (Grade B)
    uncapped = calculate_posture_score(findings, is_http=False, is_lab=False)
    assert uncapped["score"] == 80
    assert uncapped["grade"] == "B"

    # With is_http=True on public target: hard cap at 69 (Grade D)
    capped = calculate_posture_score(findings, is_http=True, is_lab=False)
    assert capped["score"] == 69
    assert capped["grade"] == "D"
    assert "Unencrypted HTTP" in capped["label"]


def test_plain_http_target_capped_in_dashboard_and_targets_summary(app):
    """Monitored targets table and dashboard analytics never show plain-HTTP above 69."""
    with app.app_context():
        create_user("http_test_user", "http_user@cyberrecon.test", "TestPass123!")
        from cyberrecon.storage import get_user_by_email
        user = get_user_by_email("http_user@cyberrecon.test")
        uid = user["id"]

        # Save an assessment for a plain-HTTP target with only 1 High finding (CR-001)
        assessment_data = {
            "target": "http://plain-insecure.example.com",
            "recon": {
                "domain": "plain-insecure.example.com",
                "ip_address": "93.184.216.34",
                "reachable": True,
                "status_code": 200,
                "final_url": "http://plain-insecure.example.com/",
                "https_enabled": False,
                "response_time": 45.0,
                "page_title": "Insecure Example",
                "server": "nginx",
                "content_type": "text/html",
                "redirect_count": 0,
                "headers": {},
                "set_cookies": [],
            },
            "findings": [
                {
                    "id": "CR-001",
                    "finding_code": "CR-001",
                    "name": "HTTPS Not Enabled",
                    "category": "Transport Security",
                    "severity": "High",
                    "evidence": "No TLS",
                }
            ],
            "finding_summary": {"High": 1, "Medium": 0, "Low": 0, "Info": 0, "Total": 1},
            "metadata": {
                "scan_id": "CR-HTTP001",
                "started_at": "2026-11-24T10:00:00Z",
                "duration_ms": 120,
                "checks_performed": 18,
                "recon_status": "Completed",
                "analysis_status": "Completed",
            },
        }

        save_assessment(assessment_data, user_id=uid)

        # 1. Targets summary table (/targets)
        targets = get_user_targets_summary(uid)
        assert len(targets) == 1
        t = targets[0]
        assert t["domain"] == "plain-insecure.example.com"
        assert t["latest_score"] <= 69, f"Target score {t['latest_score']} exceeds 69"
        assert t["latest_grade"] == "D"

        # 2. Dashboard analytics (/dashboard)
        analytics = get_dashboard_analytics(uid)
        for sc in analytics.get("scans", []):
            if sc["target"] == "http://plain-insecure.example.com":
                assert sc["score"] <= 69
                assert sc["grade"] == "D"


def test_plain_http_projections_never_exceed_69_without_tls_remediation():
    """Action plan projections on plain HTTP cannot exceed 69 unless CR-001 (HTTPS) is fixed."""
    scan_record = {
        "id": 8888,
        "scan_id": "CR-HTTP-PROJ",
        "target": "http://plain-insecure.example.com",
        "started_at": "2026-11-24T10:00:00Z",
        "duration_ms": 150,
        "checks_performed": 18,
        "recon_status": "Completed",
        "analysis_status": "Completed",
        "domain": "plain-insecure.example.com",
        "ip_address": "93.184.216.34",
        "final_url": "http://plain-insecure.example.com/",
        "http_status": 200,
        "https_enabled": 0,
        "response_time": 45.0,
        "redirect_count": 0,
        "server": "nginx",
        "content_type": "text/html",
        "created_at": "2026-11-24 10:00:00",
        "lab_mode": 0,
        "headers": {},
        "set_cookies": [],
    }

    # Scenario A: Target has CR-001 (High) and CR-003 (Medium).
    # Fixing CR-003 alone (alone_gain) still leaves target on plain HTTP -> score remains <= 69
    findings = [
        {
            "id": "CR-001",
            "finding_code": "CR-001",
            "name": "HTTPS Not Enabled",
            "category": "Transport Security",
            "severity": "High",
            "evidence": "No TLS",
        },
        {
            "id": "CR-003",
            "finding_code": "CR-003",
            "name": "Content Security Policy Missing",
            "category": "Browser Security",
            "severity": "Medium",
            "evidence": "No CSP",
        },
    ]

    model = build_report_model(
        scan_id="CR-HTTP-PROJ",
        user_id=1,
        scan_record=scan_record,
        findings=findings,
        events=[],
    )

    # Base score must be capped at <= 69
    assert model["posture"]["score"] <= 69
    assert model["posture"]["grade"] == "D"

    # Finding CR-003 alone gain cannot raise score past 69 if target is still plain HTTP
    cr003_finding = next(f for f in model["findings"] if f["finding_code"] == "CR-003")
    # Base score is 69 (since 100 - 20(CR001) - 15(CR003) = 65, capped at 65).
    # If CR003 is fixed alone, remaining is CR001, uncapped is 80, but capped at 69.
    # So new score is 69, gain is 69 - 65 = 4 pts. Capped score never exceeds 69.
    alone_new_score = model["posture"]["score"] + cr003_finding["alone_gain"]
    assert alone_new_score <= 69
