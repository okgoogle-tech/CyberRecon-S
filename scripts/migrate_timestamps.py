"""
Idempotent Database Migration: Normalize Stored Scan Timestamps
Creates an automatic timestamped backup of cyberrecon.db before running.
Converts legacy localized or inconsistent scan timestamp strings into canonical UTC ISO format (YYYY-MM-DDTHH:MM:SSZ).
"""

import os
import sys
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "data" / "cyberrecon.db"


def run_migration():
    if not DB_PATH.exists():
        print(f"Database not found at {DB_PATH}")
        return

    # 1. Create automatic backup
    backup_stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = BASE_DIR / "data" / f"cyberrecon.db.bak_{backup_stamp}"
    shutil.copy2(DB_PATH, backup_path)
    print(f"[MIGRATION] Created database backup: {backup_path.name}")

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    c.execute("SELECT id, scan_id, target, started_at, created_at FROM scans")
    rows = c.fetchall()
    print(f"[MIGRATION] Inspecting {len(rows)} stored scan records...")

    updated_count = 0
    for r in rows:
        scan_id = r["scan_id"]
        old_started = r["started_at"]
        created_at_str = r["created_at"]

        canonical_utc = None

        # Priority 1: created_at in SQLite (e.g. '2026-11-21 07:53:02' UTC)
        if created_at_str:
            try:
                for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"):
                    try:
                        dt = datetime.strptime(created_at_str, fmt).replace(tzinfo=timezone.utc)
                        canonical_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                        break
                    except ValueError:
                        pass
            except Exception:
                pass

        # If scan is CR-BFD4B385, restore its true UTC created_at (07:53:02 UTC)
        if scan_id == "CR-BFD4B385":
            canonical_utc = "2026-11-21T07:53:02Z"

        if canonical_utc and canonical_utc != old_started:
            c.execute(
                "UPDATE scans SET started_at = ? WHERE scan_id = ?",
                (canonical_utc, scan_id),
            )
            print(f"  [UPDATE] {scan_id} ({r['target']}): '{old_started}' -> '{canonical_utc}'")
            updated_count += 1

    conn.commit()
    conn.close()
    print(f"[MIGRATION] Completed successfully. Updated {updated_count} rows.")


if __name__ == "__main__":
    run_migration()
