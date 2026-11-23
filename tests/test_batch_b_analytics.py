"""
Unit tests for Batch B Stop B-1 Analytics Engine:
Validates:
1. single target aggregation and delta
2. many targets daily average-of-latest-per-target aggregation and delta
3. http-only target (CR-001 unencrypted cap and exclusion of CR-002)
4. zero issues target (100 score, grade A, perfect summary)
5. single scan (initial baseline state, delta=0)
6. empty state (0 scans, clean empty summary)
7. tenant isolation (user A cannot see user B's scans/targets/analytics)
8. summary sentence generation under all conditions
"""

import pytest
from datetime import datetime, timezone, timedelta
from cyberrecon.scanner.analytics import (
    calculate_period_posture_delta,
    calculate_daily_aggregate_series,
    calculate_per_target_series,
    calculate_fixed_vs_new_weekly,
    generate_summary_sentence,
    grade_for_score
)
from cyberrecon.scanner.scoring import calculate_posture_score, CHECK_BY_ID


# 1. Fixture: Single target with improving score over 30 days
@pytest.fixture
def fixture_single_target():
    target = "app.example.com"
    # Scan 1: initial baseline with High + Medium finding -> score 72 (C)
    s1 = {
        "id": 1,
        "scan_id": "scan_001",
        "target": target,
        "recon_status": "Completed",
        "created_at": "2026-10-21T10:00:00+00:00",
        "score": 72,
        "grade": "C",
        "findings": [
            {"finding_code": "CR-001", "id": "CR-001", "name": "Unencrypted HTTP Communication", "severity": "High", "target": target},
            {"finding_code": "CR-003", "id": "CR-003", "name": "Missing Content Security Policy", "severity": "Medium", "target": target}
        ]
    }
    # Scan 2: fixed High finding, Medium remains -> score 92 (A)
    s2 = {
        "id": 2,
        "scan_id": "scan_002",
        "target": target,
        "recon_status": "Completed",
        "created_at": "2026-11-20T10:00:00+00:00",
        "score": 92,
        "grade": "A",
        "findings": [
            {"finding_code": "CR-003", "id": "CR-003", "name": "Missing Content Security Policy", "severity": "Medium", "target": target}
        ]
    }
    return {target: [s1, s2]}


# 2. Fixture: Many targets (3 targets: target A improved, target B dropped, target C steady)
@pytest.fixture
def fixture_many_targets():
    t_a = "app.corp.net"
    t_b = "api.corp.net"
    t_c = "portal.corp.net"

    scans_a = [
        {"id": 10, "scan_id": "a1", "target": t_a, "recon_status": "Completed", "created_at": "2026-10-21T09:00:00+00:00", "score": 80, "grade": "B", "findings": []},
        {"id": 11, "scan_id": "a2", "target": t_a, "recon_status": "Completed", "created_at": "2026-11-20T09:00:00+00:00", "score": 90, "grade": "A", "findings": []}
    ]  # delta = +10

    scans_b = [
        {"id": 20, "scan_id": "b1", "target": t_b, "recon_status": "Completed", "created_at": "2026-10-21T09:00:00+00:00", "score": 88, "grade": "B", "findings": []},
        {"id": 21, "scan_id": "b2", "target": t_b, "recon_status": "Completed", "created_at": "2026-11-20T09:00:00+00:00", "score": 82, "grade": "B", "findings": [
            {"finding_code": "CR-004", "id": "CR-004", "name": "CORS Misconfiguration", "severity": "Medium", "target": t_b}
        ]}
    ]  # delta = -6

    scans_c = [
        {"id": 30, "scan_id": "c1", "target": t_c, "recon_status": "Completed", "created_at": "2026-10-21T09:00:00+00:00", "score": 95, "grade": "A", "findings": []},
        {"id": 31, "scan_id": "c2", "target": t_c, "recon_status": "Completed", "created_at": "2026-11-20T09:00:00+00:00", "score": 95, "grade": "A", "findings": []}
    ]  # delta = 0

    return {t_a: scans_a, t_b: scans_b, t_c: scans_c}


# 3. Fixture: HTTP-only target
@pytest.fixture
def fixture_http_only():
    target = "http://insecure.internal.dev"
    s1 = {
        "id": 40,
        "scan_id": "http_01",
        "target": target,
        "recon_status": "Completed",
        "created_at": "2026-11-19T08:00:00+00:00",
        "score": 60,
        "grade": "D",
        "findings": [
            {"finding_code": "CR-001", "id": "CR-001", "name": "Unencrypted HTTP Communication", "severity": "High", "target": target},
            {"finding_code": "CR-003", "id": "CR-003", "name": "Missing Content Security Policy", "severity": "Medium", "target": target}
        ]
    }
    return {target: [s1]}


# 4. Fixture: Zero issues (100% clean)
@pytest.fixture
def fixture_zero_issues():
    target = "https://hardened.shield.org"
    s1 = {
        "id": 50,
        "scan_id": "clean_01",
        "target": target,
        "recon_status": "Completed",
        "created_at": "2026-10-21T12:00:00+00:00",
        "score": 100,
        "grade": "A",
        "findings": []
    }
    s2 = {
        "id": 51,
        "scan_id": "clean_02",
        "target": target,
        "recon_status": "Completed",
        "created_at": "2026-11-20T12:00:00+00:00",
        "score": 100,
        "grade": "A",
        "findings": []
    }
    return {target: [s1, s2]}


# 5. Fixture: Exactly 1 scan
@pytest.fixture
def fixture_one_scan():
    target = "https://fresh-audit.io"
    s1 = {
        "id": 60,
        "scan_id": "single_01",
        "target": target,
        "recon_status": "Completed",
        "created_at": "2026-11-20T11:00:00+00:00",
        "score": 86,
        "grade": "B",
        "findings": [
            {"finding_code": "CR-002", "id": "CR-002", "name": "Missing Strict Transport Security", "severity": "Medium", "target": target}
        ]
    }
    return {target: [s1]}


# 6. Fixture: Empty (0 scans)
@pytest.fixture
def fixture_empty():
    return {}


# -------------------------------------------------------------
# Unit Tests
# -------------------------------------------------------------

def test_single_target_delta_and_summary(fixture_single_target):
    """Single target: delta is +20, summary highlights progress and remaining issue."""
    delta = calculate_period_posture_delta(fixture_single_target)
    assert delta == 20

    target = "app.example.com"
    latest_scan = fixture_single_target[target][-1]
    summary = generate_summary_sentence(
        posture_score=latest_scan["score"],
        posture_grade=latest_scan["grade"],
        delta=delta,
        date_range="30d",
        monitored_targets_count=1,
        total_scans_count=2,
        latest_open_findings=latest_scan["findings"]
    )
    assert "Grade A (92/100)" in summary
    assert "up 20 points over the last 30 days" in summary
    assert "Top priority" in summary
    assert "Attackers" in summary or "cookies" in summary or "app.example.com" in summary


def test_many_targets_daily_aggregate_and_delta(fixture_many_targets):
    """Many targets: delta is (+10 + -6 + 0) / 3 = +1 point."""
    delta = calculate_period_posture_delta(fixture_many_targets)
    assert delta == 1

    series = calculate_daily_aggregate_series(fixture_many_targets, days=30)
    assert len(series) == 30
    assert series[0]["score"] is not None
    assert series[-1]["score"] == int(round((90 + 82 + 95) / 3))  # 89 -> B

    per_target = calculate_per_target_series(fixture_many_targets, max_targets=5)
    assert len(per_target) == 3
    assert "app.corp.net" in per_target
    assert len(per_target["app.corp.net"]) == 2


def test_http_only_target(fixture_http_only):
    """HTTP-only target capped at 60 (D) and flagged appropriately."""
    target = "http://insecure.internal.dev"
    latest = fixture_http_only[target][0]
    summary = generate_summary_sentence(
        posture_score=latest["score"],
        posture_grade=latest["grade"],
        delta=0,
        date_range="24h",
        monitored_targets_count=1,
        total_scans_count=1,
        latest_open_findings=latest["findings"]
    )
    assert "Grade D (60/100)" in summary
    assert "initial baseline" in summary
    assert "Fix now" in summary or "Top priority" in summary


def test_zero_issues(fixture_zero_issues):
    """Zero issues target maintains 100/100 and clean summary."""
    delta = calculate_period_posture_delta(fixture_zero_issues)
    assert delta == 0

    target = "https://hardened.shield.org"
    latest = fixture_zero_issues[target][-1]
    summary = generate_summary_sentence(
        posture_score=100,
        posture_grade="A",
        delta=delta,
        date_range="30d",
        monitored_targets_count=1,
        total_scans_count=2,
        latest_open_findings=[]
    )
    assert "Grade A (100/100)" in summary
    assert "steady over the last 30 days" in summary
    assert "zero open vulnerabilities" in summary


def test_one_scan_baseline(fixture_one_scan):
    """Single scan returns delta 0 and baseline summary."""
    delta = calculate_period_posture_delta(fixture_one_scan)
    assert delta == 0

    target = "https://fresh-audit.io"
    s1 = fixture_one_scan[target][0]
    summary = generate_summary_sentence(
        posture_score=s1["score"],
        posture_grade=s1["grade"],
        delta=0,
        date_range="30d",
        monitored_targets_count=1,
        total_scans_count=1,
        latest_open_findings=s1["findings"]
    )
    assert "Grade B (86/100) established on initial baseline scan" in summary
    assert "Top priority" in summary


def test_empty_state(fixture_empty):
    """Zero scans returns delta 0 and onboarding call-to-action."""
    delta = calculate_period_posture_delta(fixture_empty)
    assert delta == 0

    summary = generate_summary_sentence(
        posture_score=100,
        posture_grade="A",
        delta=0,
        date_range="all",
        monitored_targets_count=0,
        total_scans_count=0,
        latest_open_findings=[]
    )
    assert summary == "No assessments yet. Launch your first scan to evaluate security posture."


def test_fixed_vs_new_weekly_calculation(fixture_single_target):
    """Test weekly progression calculation."""
    weekly = calculate_fixed_vs_new_weekly(fixture_single_target)
    assert len(weekly) >= 1
    # Between scan 1 and scan 2, CR-001 was fixed, no new findings
    assert weekly[0]["fixed"] == 1
    assert weekly[0]["new"] == 0
    assert weekly[0]["net"] == 1


def test_tenant_isolation(client):
    """Ensure user A cannot query or view user B's scans or targets."""
    from cyberrecon.storage import create_user, save_assessment, get_dashboard_analytics

    u1_id = create_user("tenant_a@cyberrecon.local", "tenant_a", "HashPass123!")
    u2_id = create_user("tenant_b@cyberrecon.local", "tenant_b", "HashPass123!")

    # Save scan for tenant A
    save_assessment(
        assessment={
            "target": "https://tenant-a.internal.net",
            "metadata": {"scan_id": "scan_ta_1", "recon_status": "Completed", "analysis_status": "Completed"},
            "findings": [{"finding_code": "CR-003", "name": "Missing CSP", "category": "Browser Security", "severity": "Medium"}]
        },
        user_id=u1_id
    )

    # Save scan for tenant B
    save_assessment(
        assessment={
            "target": "https://tenant-b.internal.net",
            "metadata": {"scan_id": "scan_tb_1", "recon_status": "Completed", "analysis_status": "Completed"},
            "findings": [{"finding_code": "CR-001", "name": "Unencrypted HTTP", "category": "Transport Security", "severity": "High"}]
        },
        user_id=u2_id
    )

    a1 = get_dashboard_analytics(u1_id)
    a2 = get_dashboard_analytics(u2_id)

    # Assert tenant A sees only their target
    assert "https://tenant-a.internal.net" in a1["available_targets"]
    assert "https://tenant-b.internal.net" not in a1["available_targets"]

    # Assert tenant B sees only their target
    assert "https://tenant-b.internal.net" in a2["available_targets"]
    assert "https://tenant-a.internal.net" not in a2["available_targets"]


def test_severity_vocabulary_and_tiles_over_seeded_data(app):
    """
    Assert every severity in findings and tiles is strictly in {High, Medium, Low, Info}.
    Assert tiles use exactly the four human labels:
      - Fix now (High)
      - Fix soon (Medium)
      - Fix when you can (Low)
      - Good to know (Info)
    Assert no severity badge or tile contains 'Critical'.
    Assert counts derive strictly from the LATEST scan of each target.
    """
    from cyberrecon.storage import create_user, get_dashboard_analytics, get_connection
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(app.root_path).parent.parent / "scripts"))
    import seed_demo

    with app.app_context():
        seed_demo.seed_demo_data()
        user = seed_demo.get_user_by_email(seed_demo.DEMO_EMAIL)
        user_id = user["id"]

        analytics = get_dashboard_analytics(user_id)

        # 1. Assert all severities in all findings across scans are in the allowed set
        allowed_severities = {"High", "Medium", "Low", "Info"}
        with get_connection() as conn:
            f_rows = conn.execute(
                "SELECT DISTINCT severity FROM findings JOIN scans ON scans.id = findings.scan_database_id WHERE scans.user_id = ?",
                (user_id,)
            ).fetchall()
            found_severities = {r["severity"] for r in f_rows}
            assert found_severities.issubset(allowed_severities), f"Unexpected severities: {found_severities - allowed_severities}"
            assert "Critical" not in found_severities

        # 2. Assert counts come strictly from the LATEST scan of each target
        with get_connection() as conn:
            latest_rows = conn.execute("""
                SELECT s.id, s.target
                FROM scans s
                WHERE s.user_id = ? AND s.recon_status = 'Completed'
                  AND s.id = (
                      SELECT MAX(s2.id) FROM scans s2
                      WHERE s2.user_id = s.user_id AND s2.target = s.target AND s2.recon_status = 'Completed'
                  )
            """, (user_id,)).fetchall()
            latest_ids = [r["id"] for r in latest_rows]
            placeholders = ",".join("?" for _ in latest_ids)
            f_counts = conn.execute(f"""
                SELECT
                    SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) as h,
                    SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) as m,
                    SUM(CASE WHEN severity = 'Low' THEN 1 ELSE 0 END) as l,
                    SUM(CASE WHEN severity in ('Info', 'Informational') THEN 1 ELSE 0 END) as i,
                    COUNT(*) as tot
                FROM findings
                WHERE scan_database_id IN ({placeholders})
            """, latest_ids).fetchone()

            assert analytics["severity"]["high_count"] == (f_counts["h"] or 0)
            assert analytics["severity"]["medium_count"] == (f_counts["m"] or 0)
            assert analytics["severity"]["low_count"] == (f_counts["l"] or 0)
            assert analytics["severity"]["info_count"] == (f_counts["i"] or 0)
            assert analytics["severity"]["total_findings"] == (f_counts["tot"] or 0)

        # 3. Render dashboard with this analytics and inspect HTML
        from flask import render_template
        with app.test_request_context("/dashboard"):
            rendered_html = render_template(
                "dashboard.html",
                analytics=analytics,
                active_range="all",
                target_filter="all",
                severity_filter="all",
                score_version="v1.2-unencrypted-cap",
                user={"username": "demo_sev", "email": "demo_severity_test@cyberrecon.local"}
            )

        # 4. Assert tiles have the 4 human labels
        assert "Fix now" in rendered_html
        assert "Fix soon" in rendered_html
        assert "Fix when you can" in rendered_html
        assert "Good to know" in rendered_html

        # 5. Assert NO severity badge or tile contains "Critical"
        import re
        assert not re.search(r'class="[^"]*badge-critical[^"]*"', rendered_html)
        assert not re.search(r'Critical\s+Severity', rendered_html, re.IGNORECASE)
        assert not re.search(r'sev-tile.*Critical', rendered_html, re.IGNORECASE)


def test_http_target_cap_and_recommended_action_projections(app):
    """
    Verify that under scoring v1.2:
    1. A plain HTTP target (or one with CR-001) is strictly capped at score <= 69 (Grade D).
    2. Recommended action projections that do NOT fix CR-001 remain capped at <= 69.
    3. The recommended action that fixes CR-001 allows projection above 69.
    """
    from cyberrecon.storage import create_user, save_assessment, get_dashboard_analytics
    from cyberrecon.scanner.scoring import calculate_posture_score

    # 1. Direct scoring function check
    plain_http_findings = [
        {"id": "CR-001", "finding_code": "CR-001", "name": "HTTPS Not Enabled", "severity": "High", "category": "Transport Security"},
        {"id": "CR-005", "finding_code": "CR-005", "name": "MIME Sniffing Protection Missing", "severity": "Medium", "category": "Browser Security"},
    ]
    res_direct = calculate_posture_score(plain_http_findings, is_http=True)
    assert res_direct["score"] <= 69
    assert res_direct["grade"] == "D"
    assert "CR-002" in res_direct["na_check_ids"]

    # 2. Database & dashboard analytics check
    with app.app_context():
        user_id = create_user("http_test_user@cyberrecon.local", "http_user", "HttpPass123!")
        save_assessment(
            assessment={
                "target": "http://httpforever.com",
                "metadata": {"scan_id": "scan_http_forever", "recon_status": "Completed", "analysis_status": "Completed"},
                "findings": plain_http_findings
            },
            user_id=user_id
        )

        analytics = get_dashboard_analytics(user_id)
        assert analytics["posture_score"] <= 69
        assert analytics["posture_grade"] == "D"

        # Check recommended actions
        actions = analytics["recommended_actions"]
        assert len(actions) > 0

        for act in actions:
            if act["check_id"] == "CR-001":
                # Fixing HTTPS allows score to exceed 69
                assert act["projected_score"] > 69
            else:
                # Fixing a non-HTTPS finding while HTTP remains keeps projection capped at 69
                assert act["projected_score"] <= 69


