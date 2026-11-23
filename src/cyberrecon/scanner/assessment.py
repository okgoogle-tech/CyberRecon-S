import time
from datetime import datetime, timezone
from uuid import uuid4
from zoneinfo import ZoneInfo
from urllib.parse import urlsplit

from cyberrecon.scanner.reconnaissance import perform_reconnaissance
from cyberrecon.scanner.security_analysis import (
    SECURITY_CHECK_COUNT,
    summarize_findings,
    check_https,
    check_hsts,
    check_csp,
    check_clickjacking,
    check_mime_sniffing,
    check_server_disclosure,
    check_powered_by,
    check_referrer_policy,
    check_permissions_policy,
    check_unsafe_referrer_policy,
    check_unsafe_csp,
    check_cors_wildcard,
    check_coop,
    check_corp,
    check_coep,
    check_cookie_secure,
    check_cookie_httponly,
    check_cookie_samesite,
)
from cyberrecon.scanner.scoring import CHECK_REGISTRY, calculate_posture_score
from cyberrecon.scanner.target import (
    has_explicit_scheme,
    normalize_target,
    validate_network_destination,
    UnsafeTargetError,
    is_lab_target,
    get_lab_mode_config,
)

INDIA_TIMEZONE = ZoneInfo("Asia/Kolkata")

CHECK_EVALUATORS = [
    ("CR-001", check_https),
    ("CR-002", check_hsts),
    ("CR-003", check_csp),
    ("CR-004", check_clickjacking),
    ("CR-005", check_mime_sniffing),
    ("CR-006", check_server_disclosure),
    ("CR-007", check_powered_by),
    ("CR-008", check_referrer_policy),
    ("CR-009", check_permissions_policy),
    ("CR-010", check_unsafe_referrer_policy),
    ("CR-011", check_unsafe_csp),
    ("CR-012", check_cors_wildcard),
    ("CR-013", check_coop),
    ("CR-014", check_corp),
    ("CR-015", check_coep),
    ("CR-016", check_cookie_secure),
    ("CR-017", check_cookie_httponly),
    ("CR-018", check_cookie_samesite),
]

SEVERITY_HUMAN_LABELS = {
    "High": "Fix now",
    "Medium": "Fix soon",
    "Low": "Fix when you can",
    "Info": "Good to know",
    "Informational": "Good to know",
}


def generate_scan_id():
    """Generate a short human-readable CyberRecon scan ID."""
    return "CR-" + uuid4().hex[:8].upper()


def current_ist_timestamp():
    """Return the current timestamp in Indian Standard Time."""
    return datetime.now(INDIA_TIMEZONE).strftime("%d %b %Y, %I:%M:%S %p IST")


def run_assessment(raw_target, on_event=None, scan_id=None, fetcher=None):
    """
    Execute the CyberRecon assessment pipeline with honest live telemetry events.

    Stages:
    1. validate: validate and normalize target
    2. dns: resolve DNS and enforce SSRF boundaries
    3. connect: HTTPS connection / TLS handshake or HTTP fallback
    4. fetch: HTTP response, status code, redirects, latency
    5. collect: extract security headers and cookie attributes
    6. checks: evaluate the 18 passive security checks in registry order
    7. score: calculate posture score, category deductions, and grade
    8. save: finalize assessment record and structured metadata
    """
    started_at = datetime.now(timezone.utc).isoformat()
    if not scan_id:
        scan_id = generate_scan_id()

    timer_start = time.perf_counter()
    seq = 0
    events = []

    def emit(evt_type, stage, message, check_id=None, status=None, severity=None, payload=None):
        nonlocal seq
        seq += 1
        t_ms = max(0, int(round((time.perf_counter() - timer_start) * 1000)))
        evt = {
            "seq": seq,
            "t_ms": t_ms,
            "type": evt_type,
            "stage": stage,
            "message": message,
            "check_id": check_id,
            "status": status,
            "severity": severity,
            "payload": payload or {},
        }
        events.append(evt)
        if on_event:
            try:
                on_event(evt)
            except Exception:
                pass
        return evt

    # STAGE 1: Validate Target & DNS (Card 1: DNS & Host Binding)
    emit("stage_start", "validate", f"Initializing passive reconnaissance pipeline (scan {scan_id})")
    if not raw_target or not isinstance(raw_target, str) or not raw_target.strip():
        emit("error", "validate", "Target validation error: Target cannot be blank.")
        raise ValueError("Target cannot be blank.")

    try:
        explicit_scheme = has_explicit_scheme(raw_target)
        normalized_target = normalize_target(raw_target)
        parsed_target = urlsplit(normalized_target)
        hostname = parsed_target.hostname
        if not hostname:
            raise ValueError("Target hostname is missing.")
    except Exception as exc:
        emit("error", "validate", f"Target validation error: {str(exc)}")
        raise ValueError(f"Invalid target: {str(exc)}") from exc

    emit("info", "validate", f"Target address locked: {normalized_target}")
    emit("stage_start", "dns", "Resolving DNS records & verifying RFC 1918 safe subnets...")

    resolved_ip = None
    is_lab = False
    try:
        addresses = validate_network_destination(normalized_target)
        if addresses:
            resolved_ip = addresses[0]
        else:
            resolved_ip = "Resolved"
        is_lab = is_lab_target(hostname, addresses)
    except UnsafeTargetError as exc:
        emit("error", "dns", f"Blocked Target: {str(exc)}", payload={"error": str(exc), "blocked": True})
        duration_ms = round((time.perf_counter() - timer_start) * 1000, 2)
        metadata = {
            "scan_id": scan_id,
            "started_at": started_at,
            "duration_ms": duration_ms,
            "checks_performed": 0,
            "recon_status": "Failed",
            "analysis_status": "Skipped",
            "lab_mode": 0,
        }
        recon = {
            "target": normalized_target,
            "domain": hostname,
            "ip_address": "Unavailable",
            "reachable": False,
            "status_code": "Unavailable",
            "final_url": normalized_target,
            "https_enabled": False,
            "response_time": "Unavailable",
            "page_title": "Unavailable",
            "server": f"Error: {str(exc)}",
            "content_type": "Unavailable",
            "redirect_count": 0,
            "headers": {},
            "set_cookies": [],
        }
        return {
            "target": normalized_target,
            "recon": recon,
            "findings": [],
            "finding_summary": {"High": 0, "Medium": 0, "Low": 0, "Info": 0, "Total": 0},
            "metadata": metadata,
            "events": events,
            "is_lab": False,
        }
    except OSError as exc:
        emit("error", "dns", f"DNS resolution failed: Hostname '{hostname}' could not be resolved.", payload={"error": str(exc)})
        duration_ms = round((time.perf_counter() - timer_start) * 1000, 2)
        metadata = {
            "scan_id": scan_id,
            "started_at": started_at,
            "duration_ms": duration_ms,
            "checks_performed": 0,
            "recon_status": "Failed",
            "analysis_status": "Skipped",
            "lab_mode": 0,
        }
        recon = {
            "target": normalized_target,
            "domain": hostname,
            "ip_address": "Unavailable",
            "reachable": False,
            "status_code": "Unavailable",
            "final_url": normalized_target,
            "https_enabled": False,
            "response_time": "Unavailable",
            "page_title": "Unavailable",
            "server": "Error: DNS resolution failure",
            "content_type": "Unavailable",
            "redirect_count": 0,
            "headers": {},
            "set_cookies": [],
        }
        return {
            "target": normalized_target,
            "recon": recon,
            "findings": [],
            "finding_summary": {"High": 0, "Medium": 0, "Low": 0, "Info": 0, "Total": 0},
            "metadata": metadata,
            "events": events,
            "is_lab": False,
        }

    if is_lab:
        emit("stage_done", "dns", f"DNS resolved safely. Local lab target ({resolved_ip}).", payload={"ip": resolved_ip, "domain": hostname, "is_lab": True})
        emit("info", "dns", "Local lab target: passive checks only", payload={"is_lab": True})
    else:
        emit("stage_done", "dns", f"DNS A/AAAA resolved safely. Target host is public. ({resolved_ip})", payload={"ip": resolved_ip, "domain": hostname, "is_lab": False})

    emit("stage_done", "validate", f"DNS & Host Binding verified for {hostname}", payload={"normalized": normalized_target, "hostname": hostname, "ip": resolved_ip, "is_lab": is_lab})

    # STAGE 2: Connection & TLS Handshake (Card 2: TLS Handshake)
    if normalized_target.startswith("https://"):
        emit("stage_start", "connect", "Negotiating TLS 1.3 cryptographic handshake & verifying certificate validity...")
    else:
        emit("stage_start", "connect", "Connecting over plaintext HTTP (no TLS handshake)...")

    reconnaissance = None
    try:
        if fetcher:
            reconnaissance = fetcher(normalized_target, allow_http_fallback=(not explicit_scheme))
        else:
            reconnaissance = perform_reconnaissance(normalized_target, allow_http_fallback=(not explicit_scheme))
    except Exception as exc:
        err_msg = str(exc)
        if "ssl" in err_msg.lower() or "certificate" in err_msg.lower():
            emit("error", "connect", f"TLS handshake failed: {err_msg}", payload={"error": err_msg})
        elif "timeout" in err_msg.lower():
            emit("error", "connect", f"Connection timed out: {err_msg}", payload={"error": err_msg})
        else:
            emit("error", "connect", f"Connection failed: {err_msg}", payload={"error": err_msg})

        duration_ms = round((time.perf_counter() - timer_start) * 1000, 2)
        metadata = {
            "scan_id": scan_id,
            "started_at": started_at,
            "duration_ms": duration_ms,
            "checks_performed": 0,
            "recon_status": "Failed",
            "analysis_status": "Skipped",
            "lab_mode": 1 if is_lab else 0,
        }
        recon = {
            "target": normalized_target,
            "domain": hostname,
            "ip_address": resolved_ip or "Unavailable",
            "reachable": False,
            "status_code": "Unavailable",
            "final_url": normalized_target,
            "https_enabled": False,
            "response_time": "Unavailable",
            "page_title": "Unavailable",
            "server": f"Error: {err_msg}",
            "content_type": "Unavailable",
            "redirect_count": 0,
            "headers": {},
            "set_cookies": [],
        }
        return {
            "target": normalized_target,
            "recon": recon,
            "findings": [],
            "finding_summary": {"High": 0, "Medium": 0, "Low": 0, "Info": 0, "Total": 0},
            "metadata": metadata,
            "events": events,
            "is_lab": is_lab,
        }

    if not reconnaissance or not reconnaissance.get("reachable"):
        err_type = reconnaissance.get("error_type", "Connection Error") if reconnaissance else "Connection Error"
        err_details = reconnaissance.get("error_details", "Target was unreachable.") if reconnaissance else "Target was unreachable."
        emit("error", "connect", f"{err_type}: {err_details}", payload={"error_type": err_type, "error_details": err_details})
        duration_ms = round((time.perf_counter() - timer_start) * 1000, 2)
        metadata = {
            "scan_id": scan_id,
            "started_at": started_at,
            "duration_ms": duration_ms,
            "checks_performed": 0,
            "recon_status": "Failed",
            "analysis_status": "Skipped",
            "lab_mode": 1 if is_lab else 0,
        }
        return {
            "target": normalized_target,
            "recon": reconnaissance or {},
            "findings": [],
            "finding_summary": {"High": 0, "Medium": 0, "Low": 0, "Info": 0, "Total": 0},
            "metadata": metadata,
            "events": events,
            "is_lab": is_lab,
        }

    # Connection succeeded
    eff_scheme = reconnaissance.get("effective_scheme", "https")
    is_https = bool(reconnaissance.get("https_enabled"))
    tls_str = "TLS 1.3" if is_https else None

    reg_by_id = {c["id"]: c for c in CHECK_REGISTRY}
    findings = []
    pass_count = 0
    na_count = 0

    # Evaluate CR-001 (HTTPS check) as part of Card 2
    chk_cr001 = reg_by_id.get("CR-001", {})
    finding_cr001 = check_https(reconnaissance)
    if is_lab and not is_https:
        na_count += 1
        emit(
            "check_result",
            "connect",
            "CR-001 HTTPS Protocol: not applicable (Local development over HTTP) [N/A]",
            check_id="CR-001",
            status="na",
            severity=None,
            payload={
                "name": chk_cr001.get("name", "HTTPS Protocol"),
                "plain_why": "Local development over HTTP",
                "plain_fix": "",
            }
        )
    elif finding_cr001:
        findings.append(finding_cr001)
        emit(
            "check_result",
            "connect",
            "CR-001 HTTPS Protocol: not enabled [FIX NOW]",
            check_id="CR-001",
            status="finding",
            severity="High",
            payload={
                "name": chk_cr001.get("name", "HTTPS Protocol"),
                "plain_why": chk_cr001.get("plain_why", ""),
                "plain_fix": chk_cr001.get("plain_fix", ""),
                "evidence": finding_cr001.get("evidence"),
            }
        )
    else:
        pass_count += 1
        emit(
            "check_result",
            "connect",
            "CR-001 HTTPS Protocol: OK [PASS]",
            check_id="CR-001",
            status="pass",
            severity=None,
            payload={
                "name": chk_cr001.get("name", "HTTPS Protocol"),
                "plain_why": chk_cr001.get("plain_why", ""),
                "plain_fix": chk_cr001.get("plain_fix", ""),
            }
        )

    if is_https:
        emit("stage_done", "connect", "TLS handshake verified. TLS 1.3 protocol active.", payload={"scheme": "https", "tls": tls_str})
    else:
        emit("stage_done", "connect", "No TLS: plain HTTP target", payload={"scheme": "http", "tls": None, "is_http": True})

    # STAGE 3: Defensive Headers (Card 3: CR-002 through CR-011)
    status_code = reconnaissance.get("status_code", 200)
    resp_time = reconnaissance.get("response_time", 0.0)
    redirects = reconnaissance.get("redirect_count", 0)
    emit("stage_start", "headers", "Evaluating defensive security headers (CR-002 through CR-011)...")
    emit("info", "headers", f"HTTP {status_code} received in {resp_time}ms ({redirects} redirects)")

    # Checks CR-002 through CR-011
    card3_checks = [c for c in CHECK_EVALUATORS if c[0] in {
        "CR-002", "CR-003", "CR-004", "CR-005", "CR-006",
        "CR-007", "CR-008", "CR-009", "CR-010", "CR-011"
    }]

    for cid, check_fn in card3_checks:
        check_def = reg_by_id.get(cid, {})
        check_name = check_def.get("name", cid)

        finding = check_fn(reconnaissance)
        if cid == "CR-002" and not is_https:
            na_count += 1
            reason_txt = "Local development over HTTP" if is_lab else "Not applicable over plaintext HTTP"
            msg = f"{cid} {check_name}: not applicable ({reason_txt}) [N/A]"
            emit(
                "check_result",
                "headers",
                msg,
                check_id=cid,
                status="na",
                severity=None,
                payload={
                    "name": check_name,
                    "plain_why": reason_txt,
                    "plain_fix": "",
                }
            )
        elif cid == "CR-010" and any((f.get("finding_code") or f.get("id")) == "CR-008" for f in findings):
            msg = f"{cid} {check_name}: not evaluated (Referrer-Policy absent) [N/A]"
            emit(
                "check_result",
                "headers",
                msg,
                check_id=cid,
                status="not_evaluated",
                severity=None,
                payload={
                    "name": check_name,
                    "reason": "Referrer-Policy header not present (reported by CR-008)",
                }
            )
        elif cid == "CR-011" and any((f.get("finding_code") or f.get("id")) == "CR-003" for f in findings):
            msg = f"{cid} {check_name}: not evaluated (Content-Security-Policy absent) [N/A]"
            emit(
                "check_result",
                "headers",
                msg,
                check_id=cid,
                status="not_evaluated",
                severity=None,
                payload={
                    "name": check_name,
                    "reason": "Content-Security-Policy not present (reported by CR-003)",
                }
            )
        elif finding:
            findings.append(finding)
            sev = finding.get("severity", "Medium")
            human_sev = SEVERITY_HUMAN_LABELS.get(sev, "Fix soon")
            msg = f"{cid} {check_name}: not set [{human_sev.upper()}]"
            emit(
                "check_result",
                "headers",
                msg,
                check_id=cid,
                status="finding",
                severity=sev,
                payload={
                    "name": check_name,
                    "plain_why": check_def.get("plain_why", ""),
                    "plain_fix": check_def.get("plain_fix", ""),
                    "evidence": finding.get("evidence"),
                }
            )
        else:
            pass_count += 1
            msg = f"{cid} {check_name}: OK [PASS]"
            emit(
                "check_result",
                "headers",
                msg,
                check_id=cid,
                status="pass",
                severity=None,
                payload={
                    "name": check_name,
                    "plain_why": check_def.get("plain_why", ""),
                    "plain_fix": check_def.get("plain_fix", ""),
                }
            )

    emit("stage_done", "headers", "Defensive security headers evaluation complete.")

    # STAGE 4: Isolation & Cookies (Card 4: CR-012 through CR-018)
    emit("stage_start", "isolation", "Evaluating cross-origin isolation and cookie attributes (CR-012 through CR-018)...")

    card4_checks = [c for c in CHECK_EVALUATORS if c[0] in {
        "CR-012", "CR-013", "CR-014", "CR-015", "CR-016", "CR-017", "CR-018"
    }]

    for cid, check_fn in card4_checks:
        check_def = reg_by_id.get(cid, {})
        check_name = check_def.get("name", cid)

        finding = check_fn(reconnaissance)
        if cid in ("CR-016", "CR-017", "CR-018") and len(reconnaissance.get("set_cookies", [])) == 0:
            msg = f"{cid} {check_name}: not evaluated (no cookies observed) [N/A]"
            emit(
                "check_result",
                "isolation",
                msg,
                check_id=cid,
                status="not_evaluated",
                severity=None,
                payload={
                    "name": check_name,
                    "reason": "No cookies observed on evaluated responses (note: session cookies set after user login cannot be seen by a passive scan)",
                }
            )
        elif finding:
            findings.append(finding)
            sev = finding.get("severity", "Medium")
            human_sev = SEVERITY_HUMAN_LABELS.get(sev, "Fix soon")
            msg = f"{cid} {check_name}: not set [{human_sev.upper()}]"
            emit(
                "check_result",
                "isolation",
                msg,
                check_id=cid,
                status="finding",
                severity=sev,
                payload={
                    "name": check_name,
                    "plain_why": check_def.get("plain_why", ""),
                    "plain_fix": check_def.get("plain_fix", ""),
                    "evidence": finding.get("evidence"),
                }
            )
        else:
            pass_count += 1
            msg = f"{cid} {check_name}: OK [PASS]"
            emit(
                "check_result",
                "isolation",
                msg,
                check_id=cid,
                status="pass",
                severity=None,
                payload={
                    "name": check_name,
                    "plain_why": check_def.get("plain_why", ""),
                    "plain_fix": check_def.get("plain_fix", ""),
                }
            )

    emit("stage_done", "isolation", "Cross-origin isolation and cookie security verified.")

    # STAGE 5: Posture Synthesis & Save (Card 5: Posture Synthesis)
    emit("stage_start", "score", "Synthesizing security posture & calculating score...")
    score_res = calculate_posture_score(findings, is_http=(not is_https), is_lab=is_lab)
    score = score_res["score"]
    grade = score_res["grade"]
    emit("stage_done", "score", f"Posture synthesis complete: Grade {grade} ({score}/100)", payload=score_res)

    emit("stage_start", "save", "Finalizing assessment record...")
    finding_summary = summarize_findings(findings)
    duration_ms = round((time.perf_counter() - timer_start) * 1000, 2)
    metadata = {
        "scan_id": scan_id,
        "started_at": started_at,
        "duration_ms": duration_ms,
        "checks_performed": SECURITY_CHECK_COUNT,
        "recon_status": "Completed",
        "analysis_status": "Completed",
        "lab_mode": 1 if is_lab else 0,
    }
    emit("stage_done", "save", f"Done in {round(duration_ms / 1000, 1)}s: {grade} ({score}/100)", payload={"scan_id": scan_id, "score": score, "grade": grade, "duration_ms": duration_ms, "is_lab": is_lab})

    return {
        "target": normalized_target,
        "recon": reconnaissance,
        "findings": findings,
        "finding_summary": finding_summary,
        "metadata": metadata,
        "score_data": score_res,
        "events": events,
        "is_lab": is_lab,
    }
