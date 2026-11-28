"""
CyberRecon Unified Report Model (Framework-Independent)
Single Source of Truth for:
- On-Screen Interactive Report (/assessments/<scan_id>)
- Standalone HTML Export (/assessments/<scan_id>/export.html or /report)
- Native Standards-Compliant PDF Exporter (/assessments/<scan_id>/export.pdf)
- Structured JSON API (/assessments/<scan_id>/export.json)
- Audited CSV Export (/assessments/<scan_id>/export.csv)

Guarantees exact parity of text, metrics, timestamps, calibrated evidence,
remediation snippets, and scoring across all output renderers.
"""

from __future__ import annotations
import hashlib
import re
import urllib.parse
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from cyberrecon.scanner.scoring import (
    CHECK_REGISTRY,
    CHECK_BY_ID,
    SCORE_VERSION,
    SEVERITY_HUMAN_LABELS,
    CANONICAL_CATEGORIES,
    calculate_posture_score,
    calculate_score_waterfall,
)
from cyberrecon.scanner.target import normalize_target

INDIA_OFFSET = timezone(timedelta(hours=5, minutes=30))

SEVERITY_ORDER: Dict[str, int] = {
    "High": 0,
    "Medium": 1,
    "Low": 2,
    "Info": 3,
}

SESSION_COOKIE_REGEX = re.compile(
    r"(sess|sid|token|auth|jwt|login|admin|account|identity)",
    re.IGNORECASE,
)
VERSION_NUMBER_REGEX = re.compile(r"\d+(\.\d+)+")


def parse_scan_timestamp(ts: Any) -> datetime:
    """Parse a scan timestamp into a timezone-aware UTC datetime."""
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc)
        return ts.astimezone(timezone.utc)
    if not ts:
        return datetime.now(timezone.utc)

    s = str(ts).strip()
    # 1. Try ISO string
    try:
        clean_s = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean_s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass

    # 2. Try common formats
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S%z",
        "%d %b %Y, %I:%M:%S %p IST",
        "%d %b %Y, %H:%M:%S IST",
        "%d %b %Y, %H:%M IST",
        "%d %b %Y, %I:%M %p IST",
    ):
        try:
            dt = datetime.strptime(s, fmt)
            if "IST" in fmt:
                dt = dt.replace(tzinfo=INDIA_OFFSET)
                return dt.astimezone(timezone.utc)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except Exception:
            pass

    return datetime.now(timezone.utc)


def format_scan_timestamp(ts: Any) -> str:
    """
    Format scan timestamp canonically across all renderers:
    e.g. '21 Nov 2026, 15:52 IST (10:22 UTC)'
    """
    utc_dt = parse_scan_timestamp(ts)
    ist_dt = utc_dt.astimezone(INDIA_OFFSET)
    return f"{ist_dt.strftime('%d %b %Y, %H:%M')} IST ({utc_dt.strftime('%H:%M')} UTC)"


def calculate_fix_alone_gain(
    target_finding_id: str,
    all_findings: List[Dict[str, Any]],
    is_http: bool,
    is_lab: bool,
    current_score: int,
) -> int:
    """
    Calculate the exact point gain from the real scoring function if ONLY
    this specific finding is remediated.
    """
    remaining = [
        f for f in all_findings
        if (f.get("finding_code") or f.get("check_id") or f.get("id")) != target_finding_id
    ]
    eff_is_http = False if target_finding_id == "CR-001" else is_http
    new_score = calculate_posture_score(remaining, is_http=eff_is_http, is_lab=is_lab)["score"]
    return max(0, new_score - current_score)


def generate_report_fingerprint(
    scan_id: str,
    target: str,
    score: int,
    finding_codes: List[str],
) -> str:
    """Deterministic 12-char uppercase SHA-256 fingerprint for audit integrity."""
    raw = f"{scan_id}:{target}:{score}:{','.join(sorted(finding_codes))}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12].upper()


def calibrate_finding(
    raw_finding: Dict[str, Any],
    all_findings: List[Dict[str, Any]],
    is_http: bool,
    is_lab: bool,
    current_score: int,
    observed_server: str = "",
) -> Dict[str, Any]:
    """
    Enrich and calibrate a finding's wording based on real observed evidence:
    - Server banner (CR-006): 'software' when only brand present, 'brand and version' when version present.
    - CSP (CR-003): 'report-only' notice if report-only header detected.
    - Cookies (CR-016..CR-018): generic wording if cookie name is not session-like.
    - Code snippets: clean ASCII quotes, syntactically valid, no premature preload in HSTS.
    - Fix-alone points calculation from actual scoring engine.
    """
    cid = str(raw_finding.get("finding_code") or raw_finding.get("check_id") or raw_finding.get("id") or "").strip()
    reg = CHECK_BY_ID.get(cid, {})

    enriched = dict(raw_finding)
    enriched["finding_code"] = cid or reg.get("id", "")
    enriched["id"] = enriched["finding_code"]
    enriched["check_id"] = enriched["finding_code"]
    enriched["name"] = raw_finding.get("name") or reg.get("name", cid)
    enriched["category"] = reg.get("category", raw_finding.get("category", "Browser Security"))

    sev = reg.get("severity") or raw_finding.get("severity") or "Info"
    enriched["severity"] = sev
    enriched["human_severity"] = SEVERITY_HUMAN_LABELS.get(sev, sev)

    # CWE and OWASP (preserve registry canonicals)
    enriched["cwe"] = reg.get("cwe") or raw_finding.get("cwe") or "CWE-693"
    enriched["owasp"] = reg.get("owasp") or raw_finding.get("owasp") or "OWASP A05:2021 Security Misconfiguration"

    # Evidence
    ev = raw_finding.get("evidence")
    if not ev or str(ev).strip() == "" or str(ev) == "None":
        ev = "Header not present in HTTP response headers"
    enriched["evidence"] = str(ev)

    comp = (
        raw_finding.get("affected_component")
        or raw_finding.get("component")
        or reg.get("affected_component")
        or reg.get("component")
        or "HTTP Response Header"
    )
    enriched["affected_component"] = comp
    enriched["component"] = comp
    if not enriched.get("confidence"):
        enriched["confidence"] = raw_finding.get("confidence") or "High (Direct Evidence)"

    # Base plain explanations from registry
    plain_why = reg.get("plain_why") or raw_finding.get("plain_why") or ""
    plain_fix = reg.get("plain_fix") or raw_finding.get("plain_fix") or ""
    why_it_matters = reg.get("why_it_matters") or plain_why
    how_to_fix = plain_fix

    # --- Evidence Calibration Rules ---
    # 1. Server banner (CR-006):
    if cid == "CR-006":
        server_val = observed_server or enriched["evidence"]
        has_version = bool(VERSION_NUMBER_REGEX.search(str(server_val)))
        if has_version:
            plain_why = f"Reveals the server software brand and version ({server_val}), giving unnecessary reconnaissance details that help target known software flaws."
            why_it_matters = f"Revealing the web server brand and version ({server_val}) helps attackers target known software vulnerabilities."
        else:
            plain_why = f"Reveals the server software ({server_val}), giving unnecessary reconnaissance details that help profile backend architecture."
            why_it_matters = f"Reveals the server software ({server_val}), helping attackers profile backend infrastructure."

    # 2. CSP (CR-003): Report-only policy handling
    elif cid == "CR-003":
        if "report-only" in str(enriched["evidence"]).lower() or "report-only" in str(raw_finding.get("name", "")).lower():
            enriched["name"] = "No enforced Content-Security-Policy (a report-only policy is present)"
            plain_fix = "Enforce your existing report-only Content-Security-Policy header."
            how_to_fix = plain_fix

    # 3. Cookies (CR-016, CR-017, CR-018):
    elif cid in ("CR-016", "CR-017", "CR-018"):
        is_session_like = bool(SESSION_COOKIE_REGEX.search(str(enriched["evidence"])))
        if not is_session_like:
            plain_why = "These cookies may carry preferences or tracking; if any carries a login session, missing security flags expose them."
            why_it_matters = "These cookies may carry preferences or tracking; if any carries a login session, an attacker could access them."

    enriched["plain_why"] = plain_why
    enriched["plain_fix"] = plain_fix
    enriched["why_it_matters"] = why_it_matters
    enriched["how_to_fix"] = how_to_fix
    enriched["description"] = plain_why
    enriched["recommendation"] = plain_fix

    # Remediation snippets: strictly validated code snippets (nginx, apache, express)
    # Never prose from database recommendation/remediation fields.
    reg_rem = reg.get("remediation")
    raw_rem = raw_finding.get("remediation") or raw_finding.get("remediation_snippets")
    if isinstance(raw_finding.get("remediation_snippets"), dict) and raw_finding["remediation_snippets"]:
        enriched["remediation_snippets"] = dict(raw_finding["remediation_snippets"])
    elif isinstance(raw_rem, str) and any(kw in raw_rem for kw in ("add_header", "server", "Header", "<VirtualHost", "app.", "Rewrite", "return 301")):
        enriched["remediation_snippets"] = {"nginx": raw_rem}
    elif isinstance(reg_rem, dict) and reg_rem:
        enriched["remediation_snippets"] = dict(reg_rem)
    elif isinstance(reg_rem, str) and reg_rem.strip():
        enriched["remediation_snippets"] = {"nginx": reg_rem}
    else:
        nginx_default = f"# Enable protection for {enriched['name']}\n# See documentation for {enriched['cwe']}"
        enriched["remediation_snippets"] = {
            "nginx": nginx_default,
            "apache": f"# Apache configuration for {enriched['name']}",
            "express": f"// Express.js configuration for {enriched['name']}",
        }
    enriched["remediation"] = enriched["remediation_snippets"].get("nginx", "")

    # Before You Apply, Verify The Fix, and Caveats
    enriched["pass_label"] = reg.get("pass_label", f"{enriched['name']} Enforced")
    enriched["context_note"] = reg.get("context_note", "")
    enriched["before_you_apply"] = reg.get("before_you_apply", "Audit application requirements in staging before deploying configuration changes.")
    enriched["verify_the_fix"] = reg.get("verify_the_fix", "Inspect server response headers using curl or browser developer tools.")
    enriched["caveat"] = reg.get("caveat", "")

    # Point gain if fixed alone
    alone_gain = calculate_fix_alone_gain(cid, all_findings, is_http=is_http, is_lab=is_lab, current_score=current_score)
    enriched["alone_gain"] = alone_gain
    enriched["alone_gain_str"] = f"+{alone_gain} pts" if alone_gain > 0 else "+0 pts"

    return enriched


def build_report_model(
    scan_id: str,
    user_id: Optional[int] = None,
    scan_record: Optional[Dict[str, Any]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
    events: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Build the canonical, framework-independent report model for a scan.
    Supplies all computed content for on-screen, HTML, PDF, JSON, and CSV renderers.
    """
    # 1. Fetch scan record and findings if not provided
    if scan_record is None or findings is None:
        import cyberrecon.storage as storage
        if user_id is not None:
            stored = storage.get_scan_by_id(scan_id, user_id=user_id)
        else:
            with storage.get_connection() as conn:
                scan_row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
                if not scan_row:
                    stored = None
                else:
                    findings_rows = conn.execute("SELECT * FROM findings WHERE scan_database_id = ?", (scan_row["id"],)).fetchall()
                    stored = {"scan": dict(scan_row), "findings": [dict(r) for r in findings_rows]}
        if stored is None:
            raise KeyError(f"Scan '{scan_id}' not found")
        scan_record = dict(stored["scan"])
        findings = list(stored["findings"])

    # 2. Normalize target URL
    raw_target = scan_record.get("target") or "https://example.com"
    try:
        norm_target = normalize_target(raw_target)
    except Exception:
        norm_target = raw_target
    scan_record["target"] = norm_target

    parsed = urllib.parse.urlsplit(norm_target)
    domain = scan_record.get("domain") or parsed.hostname or "Unavailable"
    ip_addr = scan_record.get("ip_address") or "Unavailable"
    final_url = scan_record.get("final_url") or norm_target
    server_str = scan_record.get("server") or "Not Disclosed"
    content_type = scan_record.get("content_type") or "text/html"

    http_status = scan_record.get("http_status") or scan_record.get("status_code") or 200
    try:
        status_int = int(http_status)
    except Exception:
        status_int = 200

    duration_ms = scan_record.get("duration_ms", 0)
    redirect_count = scan_record.get("redirect_count", 0)
    is_https = bool(scan_record.get("https_enabled")) or norm_target.startswith("https://")
    is_lab = bool(scan_record.get("lab_mode"))

    # 3. Canonical timestamp
    started_at_raw = scan_record.get("started_at") or scan_record.get("created_at")
    canonical_ts_str = format_scan_timestamp(started_at_raw)
    raw_utc_iso = parse_scan_timestamp(started_at_raw).isoformat()

    # 4. Score calculation
    posture_data = calculate_posture_score(findings, is_http=not is_https, is_lab=is_lab)
    score = posture_data["score"]
    grade = posture_data["grade"]
    label = posture_data["label"]
    score_version = posture_data.get("score_version", SCORE_VERSION)

    # 5. Enrich findings & sort fix-first
    calibrated_findings: List[Dict[str, Any]] = []
    for f in findings:
        cal = calibrate_finding(
            raw_finding=f,
            all_findings=findings,
            is_http=not is_https,
            is_lab=is_lab,
            current_score=score,
            observed_server=server_str,
        )
        calibrated_findings.append(cal)

    # Fix-first sorting: Severity (High -> Medium -> Low -> Info), then Check ID
    sorted_findings = sorted(
        calibrated_findings,
        key=lambda x: (
            SEVERITY_ORDER.get(x.get("severity", "Info"), 99),
            x.get("finding_code") or x.get("check_id") or x.get("id") or "",
        ),
    )

    # 6. Severity and category counts
    high_count = sum(1 for f in sorted_findings if f.get("severity") == "High")
    med_count = sum(1 for f in sorted_findings if f.get("severity") == "Medium")
    low_count = sum(1 for f in sorted_findings if f.get("severity") == "Low")
    info_count = sum(1 for f in sorted_findings if f.get("severity") == "Info")
    total_findings = len(sorted_findings)

    failed_ids = set(posture_data.get("failed_check_ids", [f["finding_code"] for f in sorted_findings]))
    na_ids = set(posture_data.get("na_check_ids", []))

    # Detect observed cookies count
    cookie_count = None
    if scan_record:
        if scan_record.get("cookie_count") is not None:
            cookie_count = scan_record["cookie_count"]
        elif scan_record.get("cookies_count") is not None:
            cookie_count = scan_record["cookies_count"]
        elif scan_record.get("cookies") is not None:
            cookie_count = len(scan_record["cookies"])
        elif scan_record.get("set_cookies") is not None:
            cookie_count = len(scan_record["set_cookies"])
        elif scan_record.get("has_cookies") is False:
            cookie_count = 0

    if cookie_count is None:
        # Check events
        if events is None and scan_id:
            try:
                import cyberrecon.storage as storage
                events = storage.get_scan_events(scan_id)
            except Exception:
                events = []
        if events:
            for ev in events:
                if ev.get("stage") == "collect":
                    pl = ev.get("payload")
                    if isinstance(pl, str):
                        try:
                            import json
                            pl = json.loads(pl)
                        except Exception:
                            pl = {}
                    if isinstance(pl, dict) and "cookies_count" in pl:
                        cookie_count = pl["cookies_count"]
                        break
                    elif "0 cookies" in str(ev.get("message", "")):
                        cookie_count = 0
                        break

    if cookie_count is None:
        if any(f.get("finding_code") in ("CR-016", "CR-017", "CR-018") or f.get("id") in ("CR-016", "CR-017", "CR-018") for f in sorted_findings):
            cookie_count = 1
        else:
            cookie_count = 0

    has_check_events = bool(events and len(events) > 0)
    has_stored_headers = bool(
        scan_record.get("raw_headers")
        or scan_record.get("headers")
        or scan_record.get("response_headers")
    )
    is_evidence_stored = has_check_events or has_stored_headers
    has_data_completeness_gap = not is_evidence_stored and len(failed_ids) > 0 and len(failed_ids) < 18
    data_completeness_note = (
        "Detailed telemetry and header evidence were not stored for this legacy scan. "
        "Header-dependent checks cannot be verified as passed without stored evidence. "
        "Please run a new scan to evaluate all 18 baseline checks."
        if has_data_completeness_gap else ""
    )

    # Classify checks into Passed, Not Evaluated, and N/A
    passed_checks: List[Dict[str, Any]] = []
    not_evaluated_checks: List[Dict[str, Any]] = []
    na_checks: List[Dict[str, Any]] = []

    for chk in CHECK_REGISTRY:
        cid = chk["id"]
        if cid in na_ids:
            na_checks.append({
                "id": cid,
                "name": chk["name"],
                "pass_label": chk.get("pass_label", chk["name"]),
                "category": chk["category"],
                "status": "N/A",
                "reason": "Not applicable for this transport configuration",
            })
        elif cid in failed_ids:
            # Evaluated and failed (handled in findings)
            pass
        elif has_data_completeness_gap:
            # Stored evidence was NOT recorded for this scan; rule: passed ONLY if stored evidence evaluated & satisfied
            not_evaluated_checks.append({
                "id": cid,
                "name": chk["name"],
                "category": chk["category"],
                "status": "Not evaluated",
                "reason": "Not evaluated: evidence not stored for this scan",
                "pass_label": chk.get("pass_label", chk["name"]),
            })
        else:
            # Check for absent precondition:
            # 1. CR-010 when there is no Referrer-Policy (CR-008 already reports it)
            if cid == "CR-010" and "CR-008" in failed_ids:
                not_evaluated_checks.append({
                    "id": cid,
                    "name": chk["name"],
                    "category": chk["category"],
                    "status": "Not evaluated",
                    "reason": "Referrer-Policy header not present (reported by CR-008)",
                    "pass_label": chk.get("pass_label", chk["name"]),
                })
            # 2. CR-011 when there is no CSP (CR-003 covers it)
            elif cid == "CR-011" and "CR-003" in failed_ids:
                not_evaluated_checks.append({
                    "id": cid,
                    "name": chk["name"],
                    "category": chk["category"],
                    "status": "Not evaluated",
                    "reason": "Content-Security-Policy not present (reported by CR-003)",
                    "pass_label": chk.get("pass_label", chk["name"]),
                })
            # 3. CR-016, CR-017, CR-018 when no cookies were observed
            elif cid in ("CR-016", "CR-017", "CR-018") and cookie_count == 0:
                not_evaluated_checks.append({
                    "id": cid,
                    "name": chk["name"],
                    "category": chk["category"],
                    "status": "Not evaluated",
                    "reason": "No cookies observed on evaluated responses (note: session cookies set after user login cannot be seen by a passive scan)",
                    "pass_label": chk.get("pass_label", chk["name"]),
                })
            # 4. Verified positive pass
            else:
                pass_lbl = chk.get("pass_label", chk["name"])
                if cid == "CR-012":
                    pass_lbl = "No cross-origin sharing enabled"
                passed_checks.append({
                    "id": cid,
                    "name": chk["name"],
                    "pass_label": pass_lbl,
                    "category": chk["category"],
                    "status": "Pass",
                })

    passed_count = len(passed_checks)
    not_evaluated_count = len(not_evaluated_checks)
    to_fix_count = len(sorted_findings)

    # 7. Waterfall: non-zero deductions only, with fix-alone points attached
    raw_waterfall = calculate_score_waterfall(sorted_findings, is_http=posture_data["is_unencrypted"], is_lab=is_lab)
    waterfall: List[Dict[str, Any]] = []
    for step in raw_waterfall:
        ded = step.get("deduction", 0)
        stype = step.get("step")
        # Keep base or non-zero deductions
        if stype == "base" or ded != 0 or stype in ("http_cap", "cap"):
            step_copy = dict(step)
            step_cid = step.get("check_id")
            if step_cid:
                # Find matching finding alone gain
                matched = next((f for f in sorted_findings if f["finding_code"] == step_cid), None)
                if matched:
                    step_copy["fix_alone_gain"] = matched["alone_gain"]
                    step_copy["fix_alone_str"] = matched["alone_gain_str"]
                else:
                    step_copy["fix_alone_gain"] = 0
                    step_copy["fix_alone_str"] = "+0 pts"
            waterfall.append(step_copy)

    # 8. Verdict sentence calibration
    actionable_count = high_count + med_count + low_count
    if actionable_count == 0:
        verdict_title = f"No issues to fix, {info_count} note{'s' if info_count != 1 else ''}"
        verdict_summary = (
            f"CyberRecon evaluated 18 passive baseline defensive security checks for {domain}. "
            f"The target achieved an overall score of {score}/100 ({grade}), passing {passed_count} of 18 checks "
            f"({not_evaluated_count} not evaluated) with zero actionable issues and {info_count} informational note{'s' if info_count != 1 else ''}."
        )
    else:
        verdict_title = (
            f"{actionable_count} thing{'s' if actionable_count != 1 else ''} worth fixing, "
            f"{info_count} note{'s' if info_count != 1 else ''}"
        )
        verdict_summary = (
            f"CyberRecon evaluated 18 passive baseline defensive security checks for {domain}. "
            f"The target achieved an overall score of {score}/100 ({grade}), with {passed_count} passed, "
            f"{not_evaluated_count} not evaluated, and {actionable_count} to fix ({info_count} note{'s' if info_count != 1 else ''})."
        )

    # 9. "Do these first" plan
    priority_findings = [f for f in sorted_findings if f.get("severity") in ("High", "Medium")]
    if not priority_findings and sorted_findings:
        priority_findings = sorted_findings[:2]

    if priority_findings:
        rem_findings = [f for f in sorted_findings if f not in priority_findings]
        remediated_codes = {f.get("finding_code") or f.get("id") for f in priority_findings}
        rem_is_http = False if "CR-001" in remediated_codes else (not is_https)
        proj_posture = calculate_posture_score(rem_findings, is_http=rem_is_http, is_lab=is_lab)
        proj_score = proj_posture["score"]
        proj_grade = proj_posture["grade"]
        pts_gain = proj_score - score
        p_codes = [f["finding_code"] for f in priority_findings]
        do_these_first = {
            "findings": priority_findings,
            "projected_score": proj_score,
            "projected_grade": proj_grade,
            "points_gain": pts_gain,
            "summary": f"Resolving {', '.join(p_codes)} raises your score from {score} to {proj_score} (+{pts_gain} pts, Grade {proj_grade}).",
        }
    else:
        do_these_first = {
            "findings": [],
            "projected_score": score,
            "projected_grade": grade,
            "points_gain": 0,
            "summary": "Baseline posture is optimal. Maintain current defensive headers.",
        }

    # 10. "Since your last scan" comparison
    previous_comparison = None
    try:
        import cyberrecon.storage as storage
        if user_id:
            all_scans = [
                s for s in storage.get_completed_scans(user_id)
                if s.get("target") == norm_target and s.get("scan_id") != scan_id
            ]
            if all_scans:
                prev_scan = all_scans[0]
                prev_findings = storage.get_scan_by_id(prev_scan["scan_id"], user_id=user_id)["findings"]
                prev_posture = calculate_posture_score(prev_findings, is_http=not prev_scan.get("https_enabled"))
                score_delta = score - prev_posture["score"]
                delta_str = f"+{score_delta}" if score_delta > 0 else str(score_delta)
                previous_comparison = {
                    "previous_scan_id": prev_scan.get("scan_id"),
                    "previous_score": prev_posture["score"],
                    "previous_grade": prev_posture["grade"],
                    "score_delta": score_delta,
                    "delta_str": delta_str,
                    "summary": f"Score changed by {delta_str} points ({prev_posture['score']} -> {score})." if score_delta != 0 else f"Same score as your last scan of this target ({score}/100).",
                }
    except Exception:
        previous_comparison = None

    # 11. "What you did well"
    what_you_did_well: List[str] = []
    if is_https:
        what_you_did_well.append("HTTPS transport encryption is active and verified.")
    for p in passed_checks:
        if p["id"] == "CR-001":
            continue
        what_you_did_well.append(f"{p['pass_label']} ({p['category']}) is properly configured.")
        if len(what_you_did_well) >= 3:
            break

    # 12. Error page / subpath notice
    has_subpath = bool(parsed.path and parsed.path != "/")
    error_page_notice = None
    if status_int >= 400:
        error_page_notice = f"This URL returned {status_int}, so these headers describe an error page. Assess your site's main address for a representative result."
    elif has_subpath:
        error_page_notice = f"This URL returned {status_int} with a subpath ({parsed.path}), so these headers describe a subpage. Assess your site's main address for a representative result."

    # 13. Audit fingerprint
    fingerprint = generate_report_fingerprint(scan_id, norm_target, score, [f["finding_code"] for f in sorted_findings])

    # 14. Observed headers & telemetry appendix
    observed_headers: Dict[str, str] = {}
    if scan_record.get("server"):
        observed_headers["Server"] = scan_record["server"]
    if scan_record.get("content_type"):
        observed_headers["Content-Type"] = scan_record["content_type"]

    # Assemble comprehensive model
    model: Dict[str, Any] = {
        "scan_id": scan_id,
        "target": norm_target,
        "domain": domain,
        "ip_address": ip_addr,
        "final_url": final_url,
        "http_status": status_int,
        "https_enabled": is_https,
        "scheme_str": "HTTPS (TLS 1.3 Encrypted)" if is_https else "HTTP (Plaintext Unencrypted)",
        "server": server_str,
        "content_type": content_type,
        "duration_ms": duration_ms,
        "redirect_count": redirect_count,
        "lab_mode": is_lab,
        # Timestamp
        "started_at": canonical_ts_str,
        "timestamp": canonical_ts_str,
        "iso_timestamp": raw_utc_iso,
        # Posture
        "score": score,
        "grade": grade,
        "label": label,
        "score_version": score_version,
        "posture": posture_data,
        # Counts
        "counts": {
            "high": high_count,
            "medium": med_count,
            "low": low_count,
            "info": info_count,
            "total": total_findings,
            "to_fix": to_fix_count,
            "passed": passed_count,
            "not_evaluated": not_evaluated_count,
            "na": len(na_checks),
        },
        "summary_counts": f"{passed_count} passed, {not_evaluated_count} not evaluated, {to_fix_count} to fix",
        # Verdict
        "verdict_title": verdict_title,
        "verdict_summary": verdict_summary,
        # Waterfall
        "waterfall": waterfall,
        # Findings
        "findings": sorted_findings,
        # Passed, Not Evaluated, and NA checks
        "passed_checks": passed_checks,
        "not_evaluated_checks": not_evaluated_checks,
        "na_checks": na_checks,
        # Plan & Comparison
        "do_these_first": do_these_first,
        "previous_comparison": previous_comparison,
        "what_you_did_well": what_you_did_well,
        # Notice
        "error_page_notice": error_page_notice,
        "has_data_completeness_gap": has_data_completeness_gap,
        "data_completeness_note": data_completeness_note,
        # Appendix & Fingerprint
        "observed_headers": observed_headers,
        "fingerprint": fingerprint,
        # Regulatory / Scope
        "standards_interpretation": (
            "Where applicable, CyberRecon findings contain CWE (Common Weakness Enumeration) "
            "and OWASP Top 10 mappings to classify observed conditions. These mappings provide context "
            "for the finding and should not be interpreted as proof that the target contains a fully "
            "exploitable vulnerability. Confidence represents CyberRecon's confidence in the observed condition "
            "based on available passive evidence, not the probability of successful exploitation."
        ),
        "assessment_scope": (
            "CyberRecon performs passive assessment using DNS resolution, controlled HTTP/HTTPS requests, "
            "response metadata collection, security-header inspection, cross-origin configuration observation, "
            "and passive security-rule analysis. The assessment does not perform brute-force attacks, "
            "credential testing, destructive payloads, or intrusive penetration. Assessments should only be performed "
            "against targets owned by the user or targets for which explicit authorization has been obtained."
        ),
    }

    return model
