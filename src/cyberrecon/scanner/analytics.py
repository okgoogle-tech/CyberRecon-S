"""
CyberRecon Posture & Command Center Analytics Engine.
Provides rigorous aggregation, target-consistent deltas, multi-target timeseries,
weekly remediation velocity, and plain-language executive summary generation.
"""

from datetime import datetime, timezone, timedelta
from typing import Dict, List, Any, Optional
from cyberrecon.scanner.scoring import calculate_posture_score, CHECK_BY_ID, SEVERITY_HUMAN_LABELS


def grade_for_score(score: int) -> str:
    """Return standard letter grade for posture score."""
    if score >= 90:
        return "A"
    elif score >= 80:
        return "B"
    elif score >= 70:
        return "C"
    elif score >= 60:
        return "D"
    return "F"


def label_for_grade(grade: str) -> str:
    """Return human label for grade."""
    mapping = {
        "A": "Optimal Posture",
        "B": "Good Posture",
        "C": "Fair Posture",
        "D": "Elevated Risk",
        "F": "Critical Deficiencies"
    }
    return mapping.get(grade, "Unknown")


def calculate_period_posture_delta(scans_by_target: Dict[str, List[Dict[str, Any]]]) -> int:
    """
    Calculate overall posture delta vs the start of the selected period.
    Crucially: NEVER compares one target's scan to another's!
    For each target:
      target_delta = (latest score of target) - (earliest score of target in period)
    Overall delta is the average of target deltas.
    """
    if not scans_by_target:
        return 0

    target_deltas = []
    for target, t_scans in scans_by_target.items():
        completed = [s for s in t_scans if s.get("recon_status") == "Completed"]
        if len(completed) >= 2:
            # Chronological order: earliest is completed[0], latest is completed[-1]
            t_delta = completed[-1]["score"] - completed[0]["score"]
            target_deltas.append(t_delta)
        elif len(completed) == 1:
            target_deltas.append(0)

    if not target_deltas:
        return 0
    return int(round(sum(target_deltas) / len(target_deltas)))


def calculate_daily_aggregate_series(
    scans_by_target: Dict[str, List[Dict[str, Any]]],
    days: int = 30
) -> List[Dict[str, Any]]:
    """
    Compute daily average-of-latest-per-target scores across the timeframe.
    For each day D in the last N days:
      For each monitored target:
        find its latest completed scan on or before day D.
      Aggregate score for day D is the mean of those latest scores.
    This creates a smooth, coherent trend line without sawtooth target jitter.
    """
    now = datetime.now(timezone.utc)
    dates = [(now - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(days - 1, -1, -1)]

    # Flatten and sort all completed scans by created_at
    all_completed = []
    for target, t_scans in scans_by_target.items():
        for s in t_scans:
            if s.get("recon_status") == "Completed":
                # Ensure date format is YYYY-MM-DD
                c_date = s.get("created_at", "")[:10]
                all_completed.append({
                    "target": target,
                    "date": c_date,
                    "score": s.get("score", 100),
                    "created_at": s.get("created_at", "")
                })

    all_completed.sort(key=lambda x: x["created_at"])

    series = []
    # Running latest score per target
    latest_scores: Dict[str, int] = {}
    scan_idx = 0
    n_scans = len(all_completed)

    for d in dates:
        # Advance scans up to date d
        while scan_idx < n_scans and all_completed[scan_idx]["date"] <= d:
            cur = all_completed[scan_idx]
            latest_scores[cur["target"]] = cur["score"]
            scan_idx += 1

        if latest_scores:
            avg_score = int(round(sum(latest_scores.values()) / len(latest_scores)))
        else:
            avg_score = None

        series.append({
            "date": d,
            "score": avg_score,
            "grade": grade_for_score(avg_score) if avg_score is not None else None,
            "active_targets_count": len(latest_scores)
        })

    # Forward fill or filter empty starting days if any
    first_valid = next((s["score"] for s in series if s["score"] is not None), None)
    if first_valid is not None:
        for s in series:
            if s["score"] is None:
                s["score"] = first_valid
                s["grade"] = grade_for_score(first_valid)

    return series


def calculate_per_target_series(
    scans_by_target: Dict[str, List[Dict[str, Any]]],
    max_targets: int = 5
) -> Dict[str, List[Dict[str, Any]]]:
    """
    Extract chronological score timeseries for individual monitored targets (up to max_targets).
    """
    result = {}
    target_names = sorted(list(scans_by_target.keys()))[:max_targets]

    for target in target_names:
        t_scans = scans_by_target[target]
        completed = [s for s in t_scans if s.get("recon_status") == "Completed"]
        points = []
        for s in completed:
            points.append({
                "scan_id": s.get("scan_id"),
                "date": s.get("created_at", "")[:10],
                "time": s.get("created_at", "")[11:16],
                "score": s.get("score", 100),
                "grade": s.get("grade", "A"),
            })
        result[target] = points
    return result


def calculate_fixed_vs_new_weekly(
    scans_by_target: Dict[str, List[Dict[str, Any]]]
) -> List[Dict[str, Any]]:
    """
    Calculate weekly fixed vs new findings by comparing successive scans on the same target.
    """
    weekly_data: Dict[str, Dict[str, int]] = {}

    for target, t_scans in scans_by_target.items():
        completed = [s for s in t_scans if s.get("recon_status") == "Completed"]
        for i in range(1, len(completed)):
            prev_scan = completed[i - 1]
            curr_scan = completed[i]

            prev_codes = {f.get("finding_code") or f.get("id") for f in prev_scan.get("findings", [])}
            curr_codes = {f.get("finding_code") or f.get("id") for f in curr_scan.get("findings", [])}

            fixed_count = len(prev_codes - curr_codes)
            new_count = len(curr_codes - prev_codes)

            # Determine week string (YYYY-Www)
            c_date_str = curr_scan.get("created_at", "")[:10]
            try:
                dt = datetime.strptime(c_date_str, "%Y-%m-%d")
                week_key = dt.strftime("%Y-W%U")
                week_label = dt.strftime("%b %d")
            except Exception:
                week_key = "Recent"
                week_label = "Recent"

            if week_key not in weekly_data:
                weekly_data[week_key] = {"fixed": 0, "new": 0, "week_label": week_label}
            weekly_data[week_key]["fixed"] += fixed_count
            weekly_data[week_key]["new"] += new_count

    # Convert to list sorted chronologically
    result = []
    for wk in sorted(weekly_data.keys()):
        item = weekly_data[wk]
        result.append({
            "week": wk,
            "label": item["week_label"],
            "fixed": item["fixed"],
            "new": item["new"],
            "net": item["fixed"] - item["new"]
        })
    return result


PLAIN_ISSUE_STATEMENTS = {
    "CR-001": "No TLS encryption on {domain}, leaving network traffic unencrypted and vulnerable to eavesdropping",
    "CR-002": "No Strict-Transport-Security on {domain}, allowing downgrade attacks to plain HTTP",
    "CR-003": "No Content-Security-Policy on {domain}, so the browser has no second line of defense against injected scripts",
    "CR-004": "No Clickjacking protection on {domain}, allowing malicious sites to invisibly frame pages",
    "CR-005": "No X-Content-Type-Options on {domain}, allowing browsers to guess executable MIME types",
    "CR-006": "Web server software version is disclosed on {domain}, revealing exploit targets",
    "CR-007": "Backend framework information is disclosed on {domain} via X-Powered-By",
    "CR-008": "No Referrer-Policy on {domain}, risking sensitive URL parameter leaks",
    "CR-009": "No Permissions-Policy on {domain}, leaving browser device APIs unrestricted",
    "CR-010": "Unsafe Referrer-Policy on {domain}, leaking sensitive full URLs across origins",
    "CR-011": "Potentially weak CSP on {domain}, permitting inline scripts or eval",
    "CR-012": "Wildcard CORS policy on {domain}, permitting any site to read sensitive responses",
    "CR-013": "No Cross-Origin-Opener-Policy on {domain}, allowing cross-origin window interaction",
    "CR-014": "No Cross-Origin-Resource-Policy on {domain}, allowing external sites to embed assets",
    "CR-015": "No Cross-Origin-Embedder-Policy on {domain}, loading external resources without consent",
    "CR-016": "Session cookies lack the Secure flag on {domain}, allowing plain HTTP transmission",
    "CR-017": "Session cookies lack the HttpOnly flag on {domain}, allowing client-side script access",
    "CR-018": "Session cookies lack the SameSite attribute on {domain}, risking cross-site forgery",
}


def generate_summary_sentence(
    posture_score: int,
    posture_grade: str,
    delta: int,
    date_range: str,
    monitored_targets_count: int,
    total_scans_count: int,
    latest_open_findings: List[Dict[str, Any]]
) -> str:
    """
    Generate a human-readable, plain-language executive summary sentence.
    Includes: grade and score, single-clause trend with exact delta, and top urgent issue
    in non-technical language with target domain. Zero repetition, no alarmist wording.
    """
    if total_scans_count == 0 or monitored_targets_count == 0:
        return "No assessments yet. Launch your first scan to evaluate security posture."

    period_labels = {
        "24h": "the last 24 hours",
        "7d": "the last 7 days",
        "30d": "the last 30 days",
        "all": "the observation period"
    }
    period_str = period_labels.get(date_range, "the selected period")

    # 1. Baseline / 1 scan state
    if total_scans_count == 1:
        if latest_open_findings:
            top_f = latest_open_findings[0]
            fid = top_f.get("finding_code") or top_f.get("id")
            target = top_f.get("target") or "primary target"
            clean_dom = target.replace("https://", "").replace("http://", "").rstrip("/")
            tmpl = PLAIN_ISSUE_STATEMENTS.get(fid)
            if tmpl:
                plain_stmt = tmpl.format(domain=clean_dom)
            else:
                chk = CHECK_BY_ID.get(fid, {})
                plain_stmt = chk.get("plain_why") or top_f.get("name", "security issue")
                if "." in plain_stmt:
                    plain_stmt = plain_stmt.split(".")[0].strip()
            return f"Grade {posture_grade} ({posture_score}/100) established on initial baseline scan. Top priority: {plain_stmt}."
        else:
            return f"Grade {posture_grade} ({posture_score}/100) established on initial baseline scan with zero security misconfigurations detected."

    # 2. Multi-scan state: single concise trend clause with exact math
    start_score = max(0, min(100, posture_score - delta))
    if delta > 0:
        trend_clause = f"up {delta} points over {period_str} ({start_score} to {posture_score})"
    elif delta < 0:
        trend_clause = f"down {abs(delta)} points over {period_str} ({start_score} to {posture_score})"
    else:
        trend_clause = f"steady over {period_str} at {posture_score}"

    prefix = f"Grade {posture_grade} ({posture_score}/100): "

    # Finding clause
    if latest_open_findings:
        sev_rank = {"High": 0, "Medium": 1, "Low": 2, "Info": 3, "Informational": 4}
        sorted_findings = sorted(
            latest_open_findings,
            key=lambda f: sev_rank.get(f.get("severity", "Info"), 5)
        )
        top_f = sorted_findings[0]
        fid = top_f.get("finding_code") or top_f.get("id")
        target = top_f.get("target") or "primary target"
        clean_dom = target.replace("https://", "").replace("http://", "").rstrip("/")

        tmpl = PLAIN_ISSUE_STATEMENTS.get(fid)
        if tmpl:
            plain_stmt = tmpl.format(domain=clean_dom)
        else:
            chk = CHECK_BY_ID.get(fid, {})
            plain_stmt = chk.get("plain_why") or top_f.get("name", "security issue")
            if "." in plain_stmt:
                plain_stmt = plain_stmt.split(".")[0].strip()

        sev = top_f.get("severity", "Medium")
        action_word = "Fix now" if sev == "High" else "Top priority"

        return f"{prefix}{trend_clause}. {action_word}: {plain_stmt}."
    else:
        return f"{prefix}{trend_clause} with zero open vulnerabilities across all monitored targets."
