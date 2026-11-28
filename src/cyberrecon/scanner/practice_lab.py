"""
CyberRecon Practice Lab & Guided Hardening Challenge.

Provides challenge step definitions, progress calculation based on the user's
latest lab scan telemetry, and instructions for running the safe loopback practice target.
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from cyberrecon.storage import get_connection
from cyberrecon.scanner.scoring import calculate_posture_score


CHALLENGE_STEPS: List[Dict[str, Any]] = [
    {
        "step": 1,
        "check_id": "CR-003",
        "title": "Deploy Content Security Policy (CSP)",
        "description": "Deploy baseline CSP directives restricting scripts and objects to trusted origins.",
        "header": "Content-Security-Policy: default-src 'self'",
        "control_key": "csp",
        "control_json": '{"step": 1}',
        "powershell_command": "Set-Content -Path practice_control.json -Value '{\"step\": 1}'",
        "projected_gain": "+6 pts (87/100, Grade B)",
    },
    {
        "step": 2,
        "check_id": "CR-004",
        "title": "Enforce Clickjacking Protection",
        "description": "Prevent your application from being framed in attacker pages by setting X-Frame-Options: DENY.",
        "header": "X-Frame-Options: DENY",
        "control_key": "x_frame_options",
        "control_json": '{"step": 2}',
        "powershell_command": "Set-Content -Path practice_control.json -Value '{\"step\": 2}'",
        "projected_gain": "+8 pts (95/100, Reaches Grade A!)",
    },
    {
        "step": 3,
        "check_id": "CR-005",
        "title": "MIME-Type Sniffing Defense",
        "description": "Instruct browsers to strictly enforce declared MIME content types by sending nosniff.",
        "header": "X-Content-Type-Options: nosniff",
        "control_key": "nosniff",
        "control_json": '{"step": 3}',
        "powershell_command": "Set-Content -Path practice_control.json -Value '{\"step\": 3}'",
        "projected_gain": "+2 pts (97/100, Grade A!)",
    },
    {
        "step": 4,
        "check_id": "CR-008",
        "title": "Restrict Referrer Leakage",
        "description": "Prevent sensitive paths and query strings from leaking across origins on outbound links.",
        "header": "Referrer-Policy: strict-origin-when-cross-origin",
        "control_key": "referrer_policy",
        "control_json": '{"step": 4}',
        "powershell_command": "Set-Content -Path practice_control.json -Value '{\"step\": 4}'",
        "projected_gain": "+3 pts (Reaches 100/100!)",
    },
    {
        "step": 5,
        "check_id": "CR-009",
        "title": "Restrict Device APIs & Conceal Server Signatures",
        "description": "Explicitly disable unused hardware APIs (camera, microphone) and omit server software banners.",
        "header": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
        "control_key": "permissions_policy",
        "control_json": '{"step": 5}',
        "powershell_command": "Set-Content -Path practice_control.json -Value '{\"step\": 5}'",
        "projected_gain": "+0 pts (Clean Compliance & Zero Notes)",
    },
]


def get_practice_lab_challenge(user_id: int) -> Dict[str, Any]:
    """
    Compute current state of the 5-step hardening challenge for the given user.
    Inspects findings of the user's most recent lab assessment.
    """
    default_target = "http://127.0.0.1:8765"

    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT s.id, s.scan_id, s.target, s.created_at, s.started_at, s.lab_mode, s.https_enabled
            FROM scans s
            WHERE s.user_id = ? AND (s.lab_mode = 1 OR s.target LIKE '%127.0.0.1%' OR s.target LIKE '%localhost%')
            ORDER BY s.created_at DESC, s.id DESC
            LIMIT 1
            """,
            (user_id,),
        ).fetchone()

    if not row:
        return {
            "has_scanned": False,
            "target_url": default_target,
            "current_step": 1,
            "is_completed": False,
            "grade_a_reached": False,
            "score": None,
            "grade": None,
            "scan_id": None,
            "steps": [
                {
                    **s,
                    "status": "active" if s["step"] == 1 else "pending",
                    "is_resolved": False,
                }
                for s in CHALLENGE_STEPS
            ],
            "next_fix": CHALLENGE_STEPS[0],
            "completion_message": None,
        }

    scan_db_id = row["id"]
    scan_id = row["scan_id"]
    target = row["target"] or default_target
    is_http = not bool(row["https_enabled"])
    is_lab = bool(row["lab_mode"]) or ("127.0.0.1" in target or "localhost" in target)

    with get_connection() as conn:
        f_rows = conn.execute(
            "SELECT finding_code, severity, category FROM findings WHERE scan_database_id = ?",
            (scan_db_id,),
        ).fetchall()

    findings_list = [dict(r) for r in f_rows]
    posture = calculate_posture_score(findings_list, is_http=is_http, is_lab=is_lab)
    score = posture["score"]
    grade = posture["grade"]

    failed_codes = {r["finding_code"] for r in findings_list if r.get("finding_code")}

    # Evaluate resolution per step
    steps_status = []
    first_unresolved_step = None

    for s in CHALLENGE_STEPS:
        is_resolved = s["check_id"] not in failed_codes
        step_dict = {
            **s,
            "is_resolved": is_resolved,
        }
        if not is_resolved and first_unresolved_step is None:
            first_unresolved_step = s["step"]
            step_dict["status"] = "active"
        elif is_resolved:
            step_dict["status"] = "resolved"
        else:
            step_dict["status"] = "pending"

        steps_status.append(step_dict)

    is_completed = (first_unresolved_step is None)
    active_step_num = 5 if is_completed else first_unresolved_step
    next_fix = None if is_completed else next(s for s in CHALLENGE_STEPS if s["step"] == active_step_num)
    grade_a_reached = (score is not None and score >= 90)

    completion_message = None
    if grade_a_reached:
        if is_completed:
            completion_message = "All 5 defensive security headers verified! Your practice target achieved 100/100 Grade A."
        else:
            completion_message = "You reached grade A! Remaining steps are optional polish toward 100."

    return {
        "has_scanned": True,
        "target_url": target,
        "current_step": active_step_num,
        "is_completed": is_completed,
        "grade_a_reached": grade_a_reached,
        "score": score,
        "grade": grade,
        "scan_id": scan_id,
        "steps": steps_status,
        "next_fix": next_fix,
        "completion_message": completion_message,
    }
