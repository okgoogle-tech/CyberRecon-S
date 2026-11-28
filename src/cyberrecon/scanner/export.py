"""
CyberRecon Assessment Exporters (PDF, CSV, JSON, HTML)
Handles report formatting, sanitization, CSV formula injection defense,
and dependency-free native PDF generation matching the HTML design master.
"""

from __future__ import annotations
import io
import re
import csv
import urllib.parse
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Tuple

from cyberrecon.scanner.scoring import (
    CHECK_REGISTRY,
    CHECK_BY_ID,
    SCORE_VERSION,
    SEVERITY_HUMAN_LABELS,
    CANONICAL_CATEGORIES,
    calculate_score_waterfall,
    calculate_posture_score,
)
from cyberrecon.scanner.target import normalize_target
from cyberrecon.scanner.report_model import (
    build_report_model,
    format_scan_timestamp,
    calibrate_finding,
)

CHECK_MAP: Dict[str, Dict[str, Any]] = CHECK_BY_ID

SEVERITY_ORDER: Dict[str, int] = {
    "High": 0,
    "Medium": 1,
    "Low": 2,
    "Info": 3,
}

CSV_HEADERS = [
    "Check ID",
    "Name",
    "Category",
    "Status",
    "Severity",
    "Human Severity",
    "CWE",
    "OWASP",
    "Evidence",
    "Why It Matters",
    "How to Fix",
    "Remediation Summary",
]

# Standard Adobe Type 1 Helvetica font character widths (in 1/1000 of em)
HELVETICA_WIDTHS: Dict[int, int] = {
    32: 278, 33: 278, 34: 355, 35: 556, 36: 556, 37: 889, 38: 667, 39: 191,
    40: 333, 41: 333, 42: 389, 43: 584, 44: 278, 45: 333, 46: 278, 47: 278,
    48: 556, 49: 556, 50: 556, 51: 556, 52: 556, 53: 556, 54: 556, 55: 556, 56: 556, 57: 556,
    58: 278, 59: 278, 60: 584, 61: 584, 62: 584, 63: 556, 64: 1015,
    65: 667, 66: 667, 67: 722, 68: 722, 69: 667, 70: 611, 71: 778, 72: 722, 73: 278, 74: 500,
    75: 667, 76: 556, 77: 833, 78: 722, 79: 778, 80: 667, 81: 778, 82: 722, 83: 667, 84: 611,
    85: 722, 86: 667, 87: 944, 88: 667, 89: 667, 90: 611,
    91: 278, 92: 278, 93: 278, 94: 469, 95: 556, 96: 333,
    97: 556, 98: 556, 99: 500, 100: 556, 101: 556, 102: 278, 103: 556, 104: 556, 105: 222, 106: 222,
    107: 500, 108: 222, 109: 833, 110: 556, 111: 556, 112: 556, 113: 556, 114: 333, 115: 500, 116: 278,
    117: 556, 118: 500, 119: 722, 120: 500, 121: 500, 122: 500,
    123: 334, 124: 260, 125: 334, 126: 584
}


def get_text_width(font_alias: str, size: float, text: str) -> float:
    """Calculate measured text width in points using standard Adobe font metrics."""
    if not text:
        return 0.0
    if font_alias in ("/F3", "/F4", "Courier", "Courier-Bold"):
        # Fixed-pitch Courier is exactly 600 units per em (0.6 * size)
        return len(text) * (size * 0.6)
    
    total = 0.0
    for ch in text:
        code = ord(ch)
        unit_w = HELVETICA_WIDTHS.get(code, 556)
        if font_alias in ("/F2", "Helvetica-Bold"):
            unit_w = int(unit_w * 1.06)
        total += (unit_w / 1000.0) * size
    return total


def wrap_text_measured(font_alias: str, size: float, text: str, max_width_pt: float) -> List[str]:
    """Word-wrap text into lines not exceeding max_width_pt using measured font widths."""
    if not text:
        return []
    words = str(text).split(" ")
    lines: List[str] = []
    cur: List[str] = []
    for w in words:
        candidate = " ".join(cur + [w]) if cur else w
        if get_text_width(font_alias, size, candidate) <= max_width_pt:
            cur.append(w)
        else:
            if cur:
                lines.append(" ".join(cur))
                cur = [w]
            else:
                lines.append(w)
                cur = []
    if cur:
        lines.append(" ".join(cur))
    return lines


# Backward-compatible wrapper for legacy callers
def wrap_text(text: str, max_chars: int = 85) -> list[str]:
    """Word-wrap text with character count fallback."""
    if not text:
        return []
    words = str(text).split(" ")
    lines = []
    cur: list[str] = []
    cur_len = 0
    for w in words:
        if cur_len + len(w) + (1 if cur else 0) <= max_chars:
            cur.append(w)
            cur_len += len(w) + (1 if len(cur) > 1 else 0)
        else:
            if cur:
                lines.append(" ".join(cur))
            while len(w) > max_chars:
                lines.append(w[:max_chars])
                w = w[max_chars:]
            cur = [w]
            cur_len = len(w)
    if cur:
        lines.append(" ".join(cur))
    return lines


def enrich_finding(f: Dict[str, Any]) -> Dict[str, Any]:
    """
    Enrich a finding dictionary with canonical metadata from CHECK_REGISTRY.
    Guarantees CWE, OWASP, plain_why, plain_fix, recommendation, and code snippets
    are always specific and non-generic. Prevents loss of CWEs on CR-009, 013, 014, 015.
    """
    return calibrate_finding(
        raw_finding=f,
        all_findings=[f],
        is_http=False,
        is_lab=False,
        current_score=100,
        observed_server="",
    )


def sort_findings_fix_first(findings_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sort findings fix-first: Severity (High -> Medium -> Low -> Info), then by Check ID."""
    return sorted(
        findings_list,
        key=lambda x: (
            SEVERITY_ORDER.get(x.get("severity", "Info"), 99),
            x.get("finding_code") or x.get("check_id") or x.get("id") or "",
        ),
    )


def sanitize_export_filename(target: str, scan_id: str, timestamp_str: str, ext: str) -> str:
    """
    Sanitize and construct filename strictly matching pattern:
    cyberrecon-<host>-<scanid>-<yyyymmdd>.<ext>
    Preserves hyphens and dots; lowercases host.
    """
    try:
        parsed = urllib.parse.urlparse(target)
        host = parsed.hostname or parsed.path or target
    except Exception:
        host = target

    clean_host = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", host).strip("._").lower()
    if not clean_host:
        clean_host = "target"

    date_str = ""
    if timestamp_str:
        digits = re.sub(r"\D", "", timestamp_str)
        if len(digits) >= 8:
            date_str = digits[:8]
    if not date_str:
        date_str = datetime.now(timezone.utc).strftime("%Y%m%d")

    clean_scan_id = re.sub(r"[^a-zA-Z0-9_\-]", "", scan_id)
    clean_ext = ext.lstrip(".").lower()
    return f"cyberrecon-{clean_host}-{clean_scan_id}-{date_str}.{clean_ext}"


def escape_csv_cell(val: Any) -> str:
    """Formula Injection Defense: Prefix values starting with =, +, -, @, \\t, \\r with single quote."""
    if val is None:
        return ""
    text = str(val).strip()
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def generate_csv_report(
    scan_record: dict,
    findings: list,
    posture_data: dict,
    report_model: Optional[dict] = None,
) -> str:
    """
    Generate CSV string with all 18 checks cataloged (Pass, Finding, Not evaluated, N/A)
    and robust formula injection defense.
    """
    if report_model is None:
        try:
            report_model = build_report_model(
                scan_record.get("scan_id", "CR-EXPORT"),
                scan_record=scan_record,
                findings=findings,
            )
        except Exception:
            report_model = {}

    enriched_findings = [enrich_finding(f) for f in findings]
    sorted_findings = sort_findings_fix_first(enriched_findings)
    findings_by_id = {f["finding_code"]: f for f in sorted_findings}

    not_eval_by_id = {ne["id"]: ne for ne in report_model.get("not_evaluated_checks", [])}
    na_ids = set(posture_data.get("na_check_ids", []))

    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_HEADERS)

    seen_ids = set()
    for chk in CHECK_REGISTRY:
        cid = chk["id"]
        seen_ids.add(cid)
        name = chk["name"]
        cat = chk["category"]
        cwe = chk.get("cwe", "")
        owasp = chk.get("owasp", "")

        if cid in findings_by_id:
            f = findings_by_id[cid]
            status = "Finding"
            sev = f.get("severity", "Medium")
            human_sev = f.get("human_severity", "Fix soon")
            evidence = f.get("evidence", "")
            why = f.get("plain_why", "")
            fix = f.get("plain_fix", "")
            rem = f.get("remediation", "")
        elif cid in not_eval_by_id:
            ne = not_eval_by_id[cid]
            status = "Not evaluated"
            sev = "None"
            human_sev = "Not evaluated"
            evidence = ne.get("reason", "Precondition absent")
            why = chk.get("plain_why", "")
            fix = chk.get("plain_fix", "")
            rem = ""
        elif cid in na_ids:
            status = "N/A"
            sev = "None"
            human_sev = "Not Applicable"
            evidence = "Check not applicable for this transport configuration"
            why = chk.get("plain_why", "")
            fix = chk.get("plain_fix", "")
            rem = ""
        else:
            status = "Pass"
            sev = "None"
            human_sev = "Pass"
            evidence = "Verified baseline security configuration passed"
            why = chk.get("plain_why", "")
            fix = chk.get("plain_fix", "")
            rem = ""

        writer.writerow([
            escape_csv_cell(cid),
            escape_csv_cell(name),
            escape_csv_cell(cat),
            escape_csv_cell(status),
            escape_csv_cell(sev),
            escape_csv_cell(human_sev),
            escape_csv_cell(cwe),
            escape_csv_cell(owasp),
            escape_csv_cell(evidence),
            escape_csv_cell(why),
            escape_csv_cell(fix),
            escape_csv_cell(rem),
        ])

    for f in sorted_findings:
        cid = f.get("finding_code") or f.get("check_id") or f.get("id") or ""
        if cid not in seen_ids:
            seen_ids.add(cid)
            writer.writerow([
                escape_csv_cell(cid),
                escape_csv_cell(f.get("name")),
                escape_csv_cell(f.get("category", "General")),
                escape_csv_cell(f.get("status", "Finding")),
                escape_csv_cell(f.get("severity", "Info")),
                escape_csv_cell(f.get("human_severity", "Good to know")),
                escape_csv_cell(f.get("cwe", "CWE-693")),
                escape_csv_cell(f.get("owasp", "")),
                escape_csv_cell(f.get("evidence", "")),
                escape_csv_cell(f.get("plain_why", "")),
                escape_csv_cell(f.get("plain_fix", "")),
                escape_csv_cell(f.get("remediation") or f.get("recommendation") or ""),
            ])

    return out.getvalue()


def escape_pdf_literal(text: Any) -> str:
    """
    Safely escape text for a PDF literal string inside parentheses (...).
    Preserves straight ASCII single quotes (') and double quotes (\").
    Maps non-ASCII curly quotes to ASCII straight quotes.
    """
    if text is None:
        return ""
    clean = str(text)
    clean = clean.replace("✓", "[PASS]").replace("✕", "[FAIL]")
    clean = clean.replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')
    clean = clean.replace("—", "--").replace("–", "-").replace("…", "...").replace("·", "*")
    clean = clean.encode("latin-1", "replace").decode("latin-1")
    clean = clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return clean


# Backward compatibility alias
escape_pdf_text = escape_pdf_literal


def generate_pdf_report(
    scan_record: dict,
    findings: list,
    posture_data: dict,
    report_model: Optional[dict] = None,
    return_trace: bool = False,
) -> Any:
    """
    Pure Python standards-compliant PDF 1.4 multi-page generator matching the HTML master.
    Features:
    - ISO A4 (595.28 x 841.89 pt) dimensions with measured typographic flow layout.
    - /WinAnsiEncoding font tables for lossless ASCII straight single/double quotes.
    - Title and subtitle on distinct vertical baselines (no collision).
    - Evidence box and "WHY IT MATTERS:" separated with positive non-overlapping clearance.
    - Waterfall header and first data row strictly separated with positive clearance.
    - Headings 2, 3, 4, 4b, 5, 6 with generous top clearance (no touching elements above).
    - Exposes layout_trace verifying zero overlapping lines, bboxes, and bounds compliance.
    """
    if report_model is None:
        scan_id_val = str(scan_record.get("scan_id", "CR-SCAN-01"))
        model = build_report_model(
            scan_id=scan_id_val,
            scan_record=scan_record,
            findings=findings,
        )
    else:
        model = report_model

    scan_id = model["scan_id"]
    target = model["target"]
    domain = model["domain"]
    ip_addr = model["ip_address"]
    final_url = model["final_url"]
    status_int = model["http_status"]
    is_https = model["https_enabled"]
    scheme_str = model["scheme_str"]
    duration = f"{model['duration_ms']} ms"
    server_str = model["server"]
    content_type = model["content_type"]
    redirect_count = model["redirect_count"]
    audit_date_str = model["started_at"]
    score = model["score"]
    grade = model["grade"]
    label = model["label"]
    score_version = model["score_version"]
    sorted_findings = model["findings"]
    counts = model["counts"]
    waterfall_steps = model["waterfall"]
    passed_checks = model["passed_checks"]
    passed_count = counts["passed"]
    total_findings = counts["total"]
    fingerprint = model["fingerprint"]
    error_notice = model["error_page_notice"]
    verdict_summary = model["verdict_summary"]

    pages: List[Dict[str, List]] = []
    layout_trace: List[Dict[str, Any]] = []
    rect_trace: List[Dict[str, Any]] = []

    cur_page_idx = 1
    y = 746.0

    def add_line(font: str, size: float, x: float, y_pos: float, text: str, rgb: Tuple[float, float, float], tag: Optional[str] = None, parent_tag: Optional[str] = None):
        esc = escape_pdf_literal(text)
        cur_page["lines"].append((font, size, x, y_pos, esc, rgb))
        w = get_text_width(font, size, text)
        ascender = size * 0.8
        descender = size * 0.2
        bbox = [x, y_pos - descender, x + w, y_pos + ascender]
        layout_trace.append({
            "type": "text",
            "page": cur_page_idx,
            "x": x,
            "y": y_pos,
            "font": font,
            "size": size,
            "text": text,
            "width": w,
            "height": size,
            "bbox": bbox,
            "tag": tag,
            "parent_tag": parent_tag,
        })

    def add_rect(x: float, y_pos: float, w: float, h: float, fill_rgb=None, stroke_rgb=None, lw=0.5, tag: Optional[str] = None):
        cur_page["rects"].append((x, y_pos, w, h, fill_rgb, stroke_rgb, lw))
        rect_trace.append({
            "type": "rect",
            "page": cur_page_idx,
            "x": x,
            "y": y_pos,
            "width": w,
            "height": h,
            "bbox": [x, y_pos, x + w, y_pos + h],
            "tag": tag,
        })

    def create_page(is_first: bool = False, p_num: int = 1) -> Dict[str, List]:
        pg = {
            "rects": [],
            "lines": [],
            "rules": [],
            "circles": [],
        }
        return pg

    cur_page = create_page(is_first=True, p_num=1)

    # Page 1 Header
    add_rect(0, 770.0, 595.28, 71.89, (0.06, 0.09, 0.16), None, 0, tag="header_band")
    add_line("/F2", 13.0, 45.0, 814.0, "CYBERRECON ASSESSMENT REPORT", (1.0, 1.0, 1.0), tag="doc_title", parent_tag="header_band")
    add_line("/F1", 7.5, 45.0, 796.0, "Web Vulnerability Assessment Report", (0.58, 0.64, 0.72), tag="doc_subtitle", parent_tag="header_band")

    pill_w = 160.0
    pill_x = 550.0 - pill_w
    add_rect(pill_x, 801.0, pill_w, 18.0, (0.92, 0.99, 0.96), (0.06, 0.72, 0.51), 0.75, tag="confidential_pill")
    add_line("/F2", 7.0, pill_x + 9.0, 806.0, "CONFIDENTIAL SECURITY REPORT", (0.02, 0.47, 0.34), tag="confidential_text", parent_tag="confidential_pill")
    cur_page["rules"].append((0, 770.0, 595.28, 770.0, (0.06, 0.72, 0.51), 3.0))

    def flush_page():
        nonlocal cur_page, cur_page_idx, y
        pages.append(cur_page)
        cur_page_idx += 1
        cur_page = create_page(is_first=False, p_num=cur_page_idx)
        add_rect(0, 798.0, 595.28, 43.89, (0.06, 0.09, 0.16), None, 0, tag="cont_header_band")
        add_line("/F2", 9.5, 45.0, 816.0, "CyberRecon Assessment Report (Continued)", (1.0, 1.0, 1.0), tag="cont_title", parent_tag="cont_header_band")
        add_line("/F1", 7.5, 340.0, 816.0, f"Target: {domain}  |  ID: {scan_id}", (0.58, 0.64, 0.72), tag="cont_target", parent_tag="cont_header_band")
        cur_page["rules"].append((0, 798.0, 595.28, 798.0, (0.06, 0.72, 0.51), 2.0))
        y = 776.0

    def ensure_space(needed: float):
        nonlocal y
        if y - needed < 32.0:
            flush_page()

    if error_notice:
        y -= 4
        add_rect(45, y - 22, 505, 24, (1.0, 0.98, 0.92), (0.99, 0.90, 0.54), 1.0, tag="audit_notice_box")
        add_line("/F2", 8, 55, y - 13, "Audit Notice:", (0.57, 0.25, 0.05), parent_tag="audit_notice_box")
        add_line("/F1", 8, 120, y - 13, error_notice[:90], (0.57, 0.25, 0.05), parent_tag="audit_notice_box")
        y -= 30

    meta_tiles = [
        ("SCAN ID", scan_id),
        ("TARGET", target),
        ("ASSESSMENT DATE", audit_date_str),
        ("POSTURE SCORE", f"{score}/100 ({grade})"),
        ("TRANSPORT SCHEME", "HTTPS (Encrypted)" if is_https else "HTTP (Unencrypted)"),
        ("DURATION", duration),
    ]

    tile_w = 162.0
    tile_h = 24.0
    tile_gap = 6.0
    for row_idx in range(2):
        for col_idx in range(3):
            t_idx = row_idx * 3 + col_idx
            tx_box = 45.0 + col_idx * (tile_w + tile_gap)
            ty_box = y - 34.0
            t_label, t_val = meta_tiles[t_idx]
            add_rect(tx_box, ty_box, tile_w, tile_h, (0.97, 0.98, 0.99), (0.88, 0.91, 0.94), 0.75, tag=f"meta_tile_{t_idx}")
            add_line("/F2", 6.5, tx_box + 6, ty_box + 14, t_label, (0.39, 0.45, 0.55), parent_tag=f"meta_tile_{t_idx}")
            val_font = "/F3" if t_idx in (0, 1) else "/F2"
            val_color = (0.06, 0.72, 0.51) if t_idx == 3 else (0.06, 0.09, 0.16)
            val_font_size = 7.0 if (t_idx == 2 or len(t_val) > 28) else 8.5
            add_line(val_font, val_font_size, tx_box + 6, ty_box + 4, t_val, val_color, parent_tag=f"meta_tile_{t_idx}")
        y -= 29.0

    y -= 14.0

    ring_color = (0.06, 0.72, 0.51) if score >= 80 else ((0.85, 0.47, 0.02) if score >= 70 else (0.86, 0.15, 0.15))
    ring_cx, ring_cy, ring_r = 75.0, y - 22.0, 22.0
    cur_page["circles"].append((ring_cx, ring_cy, ring_r, ring_color, 3.0))
    score_txt = str(score)
    add_line("/F2", 14, ring_cx - (8 if len(score_txt) == 2 else 11), ring_cy - 4, score_txt, (0.06, 0.09, 0.16))
    add_line("/F2", 6.5, ring_cx - 13, ring_cy - 14, f"GRADE {grade}", ring_color)

    add_line("/F2", 10, 115, y - 5, f"SECURITY POSTURE: {label.upper()}", (0.06, 0.09, 0.16))
    add_line("/F1", 7.0, 115, y - 15, f"Assessment Model: {score_version}  |  Scanned: {audit_date_str}", (0.39, 0.45, 0.55))

    summary_lines = wrap_text_measured("/F1", 7.5, verdict_summary, 435.0)
    text_cursor_y = y - 25.0
    for s_line in summary_lines:
        add_line("/F1", 7.5, 115, text_cursor_y, s_line, (0.20, 0.25, 0.32))
        text_cursor_y -= 10.0

    y = min(text_cursor_y - 4.0, y - 48.0)

    stat_w = 95.0
    stat_h = 26.0
    stat_gap = 7.5
    stats = [
        ("POSTURE SCORE", f"{score} / 100", (0.02, 0.59, 0.41)),
        ("FIX NOW (HIGH)", str(counts["high"]), (0.86, 0.15, 0.15)),
        ("FIX SOON (MED)", str(counts["medium"]), (0.85, 0.47, 0.02)),
        ("FIX WHEN YOU CAN", str(counts["low"]), (0.15, 0.39, 0.92)),
        ("GOOD TO KNOW", str(counts["info"]), (0.39, 0.45, 0.55)),
    ]
    for s_idx, (s_label, s_val, s_col) in enumerate(stats):
        sx_box = 45.0 + s_idx * (stat_w + stat_gap)
        sy_box = y - 26.0
        add_rect(sx_box, sy_box, stat_w, stat_h, (0.97, 0.98, 0.99), (0.88, 0.91, 0.94), 0.75, tag=f"stat_tile_{s_idx}")
        add_line("/F2", 6.0, sx_box + 5, sy_box + 16, s_label, (0.39, 0.45, 0.55), parent_tag=f"stat_tile_{s_idx}")
        add_line("/F2", 10, sx_box + 5, sy_box + 4, s_val, s_col, parent_tag=f"stat_tile_{s_idx}")
    y -= 36.0

    ensure_space(60.0)
    add_line("/F2", 9.0, 45, y, "1. TARGET INFORMATION & RECONNAISSANCE TELEMETRY", (0.06, 0.09, 0.16))
    y -= 6.0
    cur_page["rules"].append((45, y, 550, y, (0.88, 0.91, 0.94), 1.0))
    y -= 10.0

    table_rows = [
        ("Target URL", target),
        ("Apex Domain", domain),
        ("Resolved IP Address", ip_addr),
        ("Final Destination URL", final_url),
        ("HTTP Status Code", f"{status_int} OK" if status_int == 200 else str(status_int)),
        ("Web Server Banner", server_str),
        ("Response Content-Type", content_type),
        ("Redirects Followed", f"{redirect_count} redirects" if redirect_count else "0 (Direct)"),
        ("Transport & TLS", scheme_str),
        ("Reconnaissance Duration", duration),
    ]

    col1_x, col2_x = 45.0, 300.0
    for i in range(0, len(table_rows), 2):
        ensure_space(15.0)
        r1_label, r1_val = table_rows[i]
        add_rect(col1_x, y - 8, 85, 10, (0.97, 0.98, 0.99), None, 0, tag=f"telemetry_lbl_{i}")
        add_line("/F2", 6.5, col1_x + 4, y - 7, r1_label + ": ", (0.28, 0.33, 0.41), parent_tag=f"telemetry_lbl_{i}")
        add_line("/F3", 6.5, col1_x + 92, y - 7, r1_val[:36], (0.06, 0.09, 0.16))

        if i + 1 < len(table_rows):
            r2_label, r2_val = table_rows[i + 1]
            add_rect(col2_x, y - 8, 85, 10, (0.97, 0.98, 0.99), None, 0, tag=f"telemetry_lbl_{i+1}")
            add_line("/F2", 6.5, col2_x + 4, y - 7, r2_label + ": ", (0.28, 0.33, 0.41), parent_tag=f"telemetry_lbl_{i+1}")
            add_line("/F3", 6.5, col2_x + 92, y - 7, r2_val[:36], (0.06, 0.09, 0.16))
        y -= 11.0

    y -= 10.0

    ensure_space(50.0)
    add_line("/F2", 9.0, 45, y, "2. SECURITY SCORE CALCULATION BREAKDOWN (WATERFALL)", (0.06, 0.09, 0.16))
    y -= 6.0
    cur_page["rules"].append((45, y, 550, y, (0.88, 0.91, 0.94), 1.0))
    y -= 10.0

    add_rect(45, y - 11, 505, 11, (0.97, 0.98, 0.99), (0.88, 0.91, 0.94), 0.5, tag="waterfall_header")
    add_line("/F2", 7, 52, y - 8.0, "STEP", (0.28, 0.33, 0.41), parent_tag="waterfall_header")
    add_line("/F2", 7, 120, y - 8.0, "EVALUATION", (0.28, 0.33, 0.41), parent_tag="waterfall_header")
    add_line("/F2", 7, 360, y - 8.0, "DEDUCTION / GAIN", (0.28, 0.33, 0.41), parent_tag="waterfall_header")
    add_line("/F2", 7, 475, y - 8.0, "RUNNING SCORE", (0.28, 0.33, 0.41), parent_tag="waterfall_header")
    y -= 18.0

    for step in waterfall_steps:
        ensure_space(14.0)
        stype = step.get("step")
        stitle = step.get("title", "")
        sded = step.get("deduction", 0)
        srunning = step.get("running_score", 100)
        snote = step.get("note", "")

        add_line("/F2", 7.5, 52, y, str(stype).upper(), (0.06, 0.09, 0.16))
        add_line("/F1", 7.5, 120, y, stitle[:65], (0.12, 0.16, 0.22))

        if stype == "base":
            add_line("/F1", 7.5, 360, y, "Initial Base", (0.39, 0.45, 0.55))
            add_line("/F2", 7.5, 475, y, f"{srunning} pts", (0.02, 0.59, 0.41))
        else:
            ded_str = f"-{sded} pts" if sded > 0 else "no score impact"
            add_line("/F2", 7.5, 360, y, ded_str, (0.86, 0.15, 0.15) if sded > 0 else (0.39, 0.45, 0.55))
            add_line("/F2", 7.5, 475, y, f"{srunning} pts", (0.06, 0.09, 0.16))
        y -= 11.0

    y -= 10.0

    ensure_space(50.0)
    add_line("/F2", 9.0, 45, y, f"3. OBSERVED DEFICIENCIES & REMEDIATION ({total_findings} FINDINGS, FIX-FIRST ORDER)", (0.06, 0.09, 0.16))
    y -= 6.0
    cur_page["rules"].append((45, y, 550, y, (0.88, 0.91, 0.94), 1.0))
    y -= 8.0

    for idx, f in enumerate(sorted_findings, start=1):
        cid = f.get("finding_code") or f.get("check_id") or ""
        name = f.get("name", "Security Check Finding")
        sev = f.get("severity", "Info")
        human_sev = f.get("human_severity", "Good to know")
        cwe = f.get("cwe", "CWE-693")
        owasp = f.get("owasp", "A05:2021")
        chk_reg = CHECK_BY_ID.get(cid, {})
        evidence = f.get("evidence", "No evidence recorded.")
        why = f.get("plain_why", "")
        fix = f.get("plain_fix", "")
        caveat = f.get("caveat", "")
        alone_gain = f.get("alone_gain") or f.get("alone_score_gain", 0)
        alone_gain_str = f"+{alone_gain} pts alone" if alone_gain > 0 else ""
        confidence = f.get("confidence", "High")
        component = f.get("component") or f.get("affected_component") or chk_reg.get("component") or "HTTP Response Header"
        snippets = f.get("remediation_snippets")
        if not snippets and isinstance(f.get("remediation"), str) and f.get("remediation").strip():
            snippets = {"nginx": f.get("remediation")}
        elif not snippets:
            snippets = chk_reg.get("remediation", {})

        wrapped_why = wrap_text_measured("/F1", 7.5, why, 480.0)
        wrapped_fix = wrap_text_measured("/F2", 7.5, fix, 480.0)
        wrapped_ev = wrap_text_measured("/F3", 7.0, evidence, 480.0)

        snip_blocks = []
        for sk, slbl in [("nginx", "# Nginx:"), ("apache", "# Apache:"), ("express", "# Express:")]:
            sc = snippets.get(sk)
            if sc and str(sc).strip():
                lines = [l.strip() for l in str(sc).strip().split("\n") if l.strip()]
                if len(lines) == 1:
                    snip_blocks.append(f"{slbl} {lines[0]}")
                else:
                    snip_blocks.append(f"{slbl}\n" + "\n".join("  " + l for l in lines))

        full_snip_text = "\n".join(snip_blocks)
        wrapped_snips = []
        snippet_has_wrap = False
        if full_snip_text:
            for s_raw in full_snip_text.split("\n"):
                if get_text_width("/F3", 6.5, s_raw) <= 485.0:
                    wrapped_snips.append((s_raw, False))
                else:
                    snippet_has_wrap = True
                    for w_idx, wl in enumerate(wrap_text_measured("/F3", 6.5, s_raw, 470.0)):
                        wrapped_snips.append((wl if w_idx == 0 else f"    \\ {wl}", w_idx > 0))

        snip_box_h = len(wrapped_snips) * 7.5 + (9.0 if snippet_has_wrap else 5.0) if wrapped_snips else 0.0
        card_height = 83.0 + len(wrapped_ev) * 7.5 + len(wrapped_why) * 8.0 + len(wrapped_fix) * 8.0
        if caveat:
            card_height += 14.0
        if wrapped_snips:
            card_height += 14.0 + snip_box_h

        ensure_space(card_height + 4.0)

        card_start_y = y
        card_bg = (1.0, 1.0, 1.0)
        card_border = (0.88, 0.91, 0.94)

        if sev == "High":
            badge_bg = (0.99, 0.93, 0.93)
            rail_col = (0.86, 0.15, 0.15)
        elif sev == "Medium":
            badge_bg = (1.0, 0.95, 0.90)
            rail_col = (0.85, 0.47, 0.02)
        elif sev == "Low":
            badge_bg = (0.93, 0.96, 1.0)
            rail_col = (0.15, 0.39, 0.92)
        else:
            badge_bg = (0.95, 0.96, 0.97)
            rail_col = (0.39, 0.45, 0.55)

        card_tag = f"finding_card_{cid}"
        add_rect(45, card_start_y - card_height, 505, card_height, card_bg, card_border, 0.75, tag=card_tag)
        cur_page["rects"].append((45, card_start_y - card_height, 4, card_height, rail_col, None, 0))

        pill_label = human_sev.upper()
        p_w = get_text_width("/F2", 6.5, pill_label) + 12
        add_rect(55, y - 14, p_w, 12, badge_bg, rail_col, 0.5, tag=f"badge_{cid}")
        add_line("/F2", 6.5, 61, y - 10.5, pill_label, rail_col, parent_tag=f"badge_{cid}")

        title_x = 55 + p_w + 8
        add_line("/F3", 7.5, title_x, y - 10.5, cid, (0.28, 0.33, 0.41), parent_tag=card_tag)
        add_line("/F2", 8.0, title_x + 45, y - 10.5, name[:46], (0.06, 0.09, 0.16), parent_tag=card_tag)
        if alone_gain_str:
            add_line("/F2", 7.0, 435, y - 10.5, f"Fixing this alone: {alone_gain_str}", (0.02, 0.59, 0.41), parent_tag=card_tag)
        y -= 17.0

        add_rect(49, y - 10, 497, 12, (0.97, 0.98, 0.99), (0.94, 0.96, 0.98), 0.5, tag=f"meta_row_{cid}")
        meta_str = f"SEVERITY: {sev}  |  CONFIDENCE: {confidence}  |  COMPONENT: {component}  |  {cwe}  |  {owasp}"
        add_line("/F1", 6.5, 54, y - 6.5, meta_str, (0.39, 0.45, 0.55), parent_tag=f"meta_row_{cid}")
        y -= 18.0

        add_line("/F2", 6.5, 50, y, "OBSERVED EVIDENCE:", (0.39, 0.45, 0.55), parent_tag=card_tag)
        y -= 7.0
        ev_box_h = len(wrapped_ev) * 7.5 + 4.0
        ev_box_y = y - ev_box_h
        ev_tag = f"ev_box_{cid}"
        add_rect(49, ev_box_y, 497, ev_box_h, (0.06, 0.09, 0.16), None, 0, tag=ev_tag)
        ev_text_y = y - 6.5
        for ev_line in wrapped_ev:
            add_line("/F3", 6.5, 54, ev_text_y, ev_line, (0.06, 0.72, 0.51), parent_tag=ev_tag)
            ev_text_y -= 7.5

        y = ev_box_y - 9.0

        add_line("/F2", 6.5, 50, y, "WHY IT MATTERS:", (0.39, 0.45, 0.55), parent_tag=card_tag)
        y -= 9.0
        for w_line in wrapped_why:
            add_line("/F1", 7.0, 54, y, w_line, (0.20, 0.25, 0.32), parent_tag=card_tag)
            y -= 8.0
        y -= 2.0

        add_line("/F2", 6.5, 50, y, "HOW TO FIX:", (0.02, 0.59, 0.41), parent_tag=card_tag)
        y -= 9.0
        for fix_line in wrapped_fix:
            add_line("/F2", 7.0, 54, y, fix_line, (0.02, 0.59, 0.41), parent_tag=card_tag)
            y -= 8.0
        y -= 2.0

        if caveat:
            add_line("/F2", 6.5, 50, y, "CAUTION & ENVIRONMENT IMPACT:", (0.85, 0.47, 0.02), parent_tag=card_tag)
            y -= 8.5
            for cav_line in wrap_text_measured("/F1", 6.5, caveat, 480.0):
                add_line("/F1", 6.5, 54, y, cav_line, (0.85, 0.47, 0.02), parent_tag=card_tag)
                y -= 8.0
            y -= 2.0

        if wrapped_snips:
            add_line("/F2", 6.5, 50, y, "NGINX REMEDIATION SNIPPET (WITH APACHE & EXPRESS EQUIVALENTS):", (0.39, 0.45, 0.55), parent_tag=card_tag)
            y -= 8.0
            snip_box_y = y - snip_box_h
            snip_tag = f"snip_box_{cid}"
            add_rect(49, snip_box_y, 497, snip_box_h, (0.97, 0.98, 0.99), (0.88, 0.91, 0.94), 0.5, tag=snip_tag)
            snip_text_y = y - 6.0
            for snip_txt, is_cont in wrapped_snips:
                add_line("/F3", 6.5, 54, snip_text_y, snip_txt, (0.06, 0.09, 0.16), parent_tag=snip_tag)
                snip_text_y -= 7.5
            if snippet_has_wrap:
                add_line("/F1", 5.5, 54, snip_text_y - 1.0, "[Wrapped for print; the HTML report has the original line]", (0.58, 0.64, 0.72), parent_tag=snip_tag)
            y = snip_box_y - 6.0

        y = card_start_y - card_height - 5.0

    y -= 6.0

    ensure_space(20.0)
    add_line("/F2", 9.0, 45, y, f"4. PASSED CHECKS CATALOG ({passed_count} OF 18 VERIFIED)", (0.06, 0.09, 0.16))
    y -= 6.0
    cur_page["rules"].append((45, y, 550, y, (0.88, 0.91, 0.94), 1.0))
    y -= 5.0

    for i in range(0, len(passed_checks), 2):
        ensure_space(14.0)
        p1 = passed_checks[i]
        add_line("/F2", 7.5, col1_x, y, f"[PASS] {p1['id']}: {p1['pass_label']}", (0.02, 0.59, 0.41))
        add_line("/F1", 6.5, col1_x + 35, y - 8, p1["category"], (0.58, 0.64, 0.72))

        if i + 1 < len(passed_checks):
            p2 = passed_checks[i + 1]
            add_line("/F2", 7.5, col2_x, y, f"[PASS] {p2['id']}: {p2['pass_label']}", (0.02, 0.59, 0.41))
            add_line("/F1", 6.5, col2_x + 35, y - 8, p2["category"], (0.58, 0.64, 0.72))
        y -= 16.0

    not_eval_list = model.get("not_evaluated_checks", [])
    if not_eval_list:
        y -= 6.0
        ensure_space(20.0)
        eval_subtitle = (
            f"4b. NOT EVALUATED CHECKS ({len(not_eval_list)} OF 18 EVIDENCE NOT STORED)"
            if model.get("has_data_completeness_gap")
            else f"4b. NOT EVALUATED CHECKS ({len(not_eval_list)} OF 18 PRECONDITION ABSENT)"
        )
        add_line("/F2", 9.0, 45, y, eval_subtitle, (0.06, 0.09, 0.16))
        y -= 6.0
        cur_page["rules"].append((45, y, 550, y, (0.88, 0.91, 0.94), 1.0))
        y -= 5.0
        col1_x, col2_x = 45.0, 300.0
        for i in range(0, len(not_eval_list), 2):
            ne1 = not_eval_list[i]
            r1_lines = wrap_text_measured("/F1", 6.0, f"Reason: {ne1['reason']}", 215.0)

            ne2 = not_eval_list[i + 1] if i + 1 < len(not_eval_list) else None
            r2_lines = wrap_text_measured("/F1", 6.0, f"Reason: {ne2['reason']}", 215.0) if ne2 else []

            max_r_lines = max(len(r1_lines), len(r2_lines))
            row_h = 7.5 + max_r_lines * 6.5
            ensure_space(row_h + 1.0)

            add_line("/F2", 7.0, col1_x, y, "[N/E]", (0.39, 0.45, 0.55))
            add_line("/F2", 7.0, col1_x + 30, y, f"{ne1['id']}: {ne1['name']}", (0.06, 0.09, 0.16))
            ry1 = y - 7.5
            for r1l in r1_lines:
                add_line("/F1", 6.0, col1_x + 30, ry1, r1l, (0.39, 0.45, 0.55))
                ry1 -= 7.5

            if ne2:
                add_line("/F2", 7.0, col2_x, y, "[N/E]", (0.39, 0.45, 0.55))
                add_line("/F2", 7.0, col2_x + 30, y, f"{ne2['id']}: {ne2['name']}", (0.06, 0.09, 0.16))
                ry2 = y - 7.5
                for r2l in r2_lines:
                    add_line("/F1", 6.0, col2_x + 30, ry2, r2l, (0.39, 0.45, 0.55))
                    ry2 -= 7.5
            y -= row_h + 1.0

    y -= 6.0

    ensure_space(20.0)
    add_line("/F2", 9.0, 45, y, "5. STANDARDS INTERPRETATION", (0.06, 0.09, 0.16))
    y -= 6.0
    cur_page["rules"].append((45, y, 550, y, (0.88, 0.91, 0.94), 1.0))
    y -= 6.0
    for s_line in wrap_text_measured("/F1", 6.5, model["standards_interpretation"], 505.0):
        add_line("/F1", 6.5, 48, y, s_line, (0.39, 0.45, 0.55))
        y -= 7.5

    y -= 6.0

    ensure_space(20.0)
    add_line("/F2", 9.0, 45, y, "6. ASSESSMENT SCOPE & LIMITATIONS", (0.06, 0.09, 0.16))
    y -= 6.0
    cur_page["rules"].append((45, y, 550, y, (0.88, 0.91, 0.94), 1.0))
    y -= 6.0
    for sc_line in wrap_text_measured("/F1", 6.5, model["assessment_scope"], 505.0):
        add_line("/F1", 6.5, 48, y, sc_line, (0.39, 0.45, 0.55))
        y -= 7.5

    pages.append(cur_page)
    total_pages = len(pages)

    objects = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"")  # placeholder for Pages dict
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>")

    page_obj_ids = []
    page_contents = []

    next_id = 7
    for p_idx, pg in enumerate(pages, start=1):
        p_id = next_id
        s_id = next_id + 1
        next_id += 2
        page_obj_ids.append(p_id)

        stream_parts = []

        for rx, ry, rw, rh, fill_rgb, stroke_rgb, lw in pg["rects"]:
            if fill_rgb and stroke_rgb:
                fr, fg, fb = fill_rgb
                sr, sg, sb = stroke_rgb
                stream_parts.append(f"{fr} {fg} {fb} rg {sr} {sg} {sb} RG {lw} w {rx} {ry} {rw} {rh} re B\n")
            elif fill_rgb:
                fr, fg, fb = fill_rgb
                stream_parts.append(f"{fr} {fg} {fb} rg {rx} {ry} {rw} {rh} re f\n")
            elif stroke_rgb:
                sr, sg, sb = stroke_rgb
                stream_parts.append(f"{sr} {sg} {sb} RG {lw} w {rx} {ry} {rw} {rh} re S\n")

        for cx, cy, cr, stroke_rgb, lw in pg["circles"]:
            sr, sg, sb = stroke_rgb
            c_val = 0.55228475 * cr
            stream_parts.append(f"{sr} {sg} {sb} RG {lw} w\n")
            stream_parts.append(f"{cx+cr} {cy} m ")
            stream_parts.append(f"{cx+cr} {cy+c_val} {cx+c_val} {cy+cr} {cx} {cy+cr} c ")
            stream_parts.append(f"{cx-c_val} {cy+cr} {cx-cr} {cy+c_val} {cx-cr} {cy} c ")
            stream_parts.append(f"{cx-cr} {cy-c_val} {cx-c_val} {cy-cr} {cx} {cy-cr} c ")
            stream_parts.append(f"{cx+c_val} {cy-cr} {cx+cr} {cy-c_val} {cx+cr} {cy} c S\n")

        for x1, y1, x2, y2, stroke_rgb, lw in pg["rules"]:
            sr, sg, sb = stroke_rgb
            stream_parts.append(f"{sr} {sg} {sb} RG {lw} w {x1} {y1} m {x2} {y2} l S\n")

        for font_tag, size, tx, ty, esc_txt, rgb in pg["lines"]:
            tr, tg, tb = rgb
            stream_parts.append(f"BT {font_tag} {size} Tf {tr} {tg} {tb} rg 1 0 0 1 {tx} {ty} Tm ({esc_txt}) Tj ET\n")

        stream_parts.append("0.88 0.91 0.94 RG 0.5 w 45 34 m 550 34 l S\n")
        f_left = escape_pdf_literal(f"CyberRecon Security Report  |  Target: {domain}  |  Scan ID: {scan_id}  |  SHA: {fingerprint}")
        f_right = escape_pdf_literal(f"Page {p_idx} of {total_pages}")
        stream_parts.append(f"BT /F1 6.5 Tf 0.39 0.45 0.55 rg 1 0 0 1 45 22 Tm ({f_left}) Tj ET\n")
        stream_parts.append(f"BT /F2 6.5 Tf 0.39 0.45 0.55 rg 1 0 0 1 500 22 Tm ({f_right}) Tj ET\n")
        notice_line = escape_pdf_literal("PASSIVE RECONNAISSANCE NOTICE & AUTHORIZATION: Non-intrusive evaluation of authorized targets only.")
        stream_parts.append(f"BT /F1 5.5 Tf 0.58 0.64 0.72 rg 1 0 0 1 45 12 Tm ({notice_line}) Tj ET\n")

        c_stream = "".join(stream_parts).encode("latin-1")
        page_contents.append((p_id, s_id, c_stream))

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {total_pages} >>".encode("latin-1")

    for pid, sid, c_stream in page_contents:
        page_dict = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.28 841.89] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> "
            f"/Contents {sid} 0 R >>"
        ).encode("latin-1")
        objects.append(page_dict)
        stream_obj = (
            f"<< /Length {len(c_stream)} >>\nstream\n".encode("latin-1")
            + c_stream
            + b"\nendstream"
        )
        objects.append(stream_obj)

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for idx_obj, obj in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{idx_obj} 0 obj\n".encode("latin-1"))
        output.extend(obj)
        output.extend(b"\nendobj\n")

    xref_offset = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("latin-1"))
    for off in offsets[1:]:
        output.extend(f"{off:010d} 00000 n \n".encode("latin-1"))

    output.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode(
            "latin-1"
        )
    )

    pdf_bytes = bytes(output)
    generate_pdf_report.last_layout_trace = layout_trace
    generate_pdf_report.last_rect_trace = rect_trace

    if return_trace:
        return pdf_bytes, layout_trace
    return pdf_bytes
