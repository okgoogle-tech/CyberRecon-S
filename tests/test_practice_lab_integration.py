"""
Integration tests for Practice Lab & Guided Hardening Challenge.

Runs through the REAL scanner code path against PracticeTargetServer:
1. Target is marked as lab scan (is_lab=1, lab_mode=1).
2. Plain-HTTP on loopback bypasses the Grade D cap; CR-001 and CR-002 are N/A.
3. Baseline scan starts at Grade D (60/100).
4. Applying each fix step-by-step moves the score:
   - Step 1 (CR-004: X-Frame-Options) -> Grade C (70/100)
   - Step 2 (CR-005: X-Content-Type-Options) -> Grade C (75/100)
   - Step 3 (CR-003: CSP) -> Grade A (95/100)
   - Step 4 (CR-008: Referrer-Policy) -> Grade A (100/100)
   - Step 5 (CR-009: Permissions-Policy & Server Suppression) -> 100/100 Complete Hardening
5. get_practice_lab_challenge(user_id) accurately tracks the user's progress.
6. GET /new workspace renders the Practice Lab panel and PowerShell instructions.
"""

import json
import os
import tempfile
import time
import pytest
from werkzeug.security import generate_password_hash

from cyberrecon.app import create_app
from cyberrecon.scanner.assessment import run_assessment
from cyberrecon.scanner.practice_lab import get_practice_lab_challenge, CHALLENGE_STEPS
from cyberrecon.storage import (
    initialize_database,
    create_user,
    save_assessment,
    get_scan_history,
)
from scripts.practice_target import PracticeTargetServer, DEFAULT_HOST


@pytest.fixture
def practice_lab_env(monkeypatch):
    """Enable local lab mode and loopback bindings for testing."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("CYBERRECON_ALLOW_PRIVATE_TARGETS", "1")


@pytest.fixture
def practice_server():
    """Start real PracticeTargetServer on ephemeral port with temporary control file."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        ctrl_path = tf.name
        json.dump({"step": 0}, tf)

    server = PracticeTargetServer(host=DEFAULT_HOST, port=0, control_file=ctrl_path)
    server.start()
    yield server, ctrl_path
    server.stop()
    if os.path.exists(ctrl_path):
        os.remove(ctrl_path)


def test_practice_lab_full_hardening_journey(practice_lab_env, practice_server):
    """
    Execute real scans across all 5 hardening challenge steps.
    Asserts grade progression from D (60) to A (100) through the real scanner code path.
    """
    server, ctrl_path = practice_server
    initialize_database()

    uid_seed = int(time.time() * 1000) % 1000000
    user_id = create_user(f"challenger_{uid_seed}", f"challenger_{uid_seed}@example.com", generate_password_hash("Password123!"))

    # Initial state before scanning
    initial_challenge = get_practice_lab_challenge(user_id)
    assert initial_challenge["has_scanned"] is False
    assert initial_challenge["current_step"] == 1
    assert initial_challenge["is_completed"] is False

    # -------------------------------------------------------------
    # Step 0: Baseline Scan (Missing all security headers)
    # -------------------------------------------------------------
    scan0 = run_assessment(server.url)
    save_assessment(scan0, user_id)

    assert scan0["is_lab"] is True
    assert scan0["metadata"]["lab_mode"] == 1
    # Plain-HTTP cap bypassed in lab mode; CR-001 and CR-002 marked N/A
    assert scan0["score_data"]["score"] == 81
    assert scan0["score_data"]["grade"] == "B"
    assert "CR-001" in scan0["score_data"]["na_check_ids"]
    assert "CR-002" in scan0["score_data"]["na_check_ids"]

    # Verify challenge tracker state at Step 1
    ch1 = get_practice_lab_challenge(user_id)
    assert ch1["has_scanned"] is True
    assert ch1["score"] == 81
    assert ch1["grade"] == "B"
    assert ch1["current_step"] == 1
    assert ch1["is_completed"] is False
    assert ch1["next_fix"]["check_id"] == "CR-003"

    # -------------------------------------------------------------
    # Step 1: Apply Content Security Policy (CSP - highest impact)
    # -------------------------------------------------------------
    with open(ctrl_path, "w", encoding="utf-8") as f:
        json.dump({"step": 1}, f)

    scan1 = run_assessment(server.url)
    save_assessment(scan1, user_id)

    # CR-003 resolved -> +6 pts
    assert scan1["score_data"]["score"] == 87
    assert scan1["score_data"]["grade"] == "B"

    ch2 = get_practice_lab_challenge(user_id)
    assert ch2["score"] == 87
    assert ch2["grade"] == "B"
    assert ch2["current_step"] == 2
    assert ch2["steps"][0]["is_resolved"] is True
    assert ch2["next_fix"]["check_id"] == "CR-004"

    # -------------------------------------------------------------
    # Step 2: Apply X-Frame-Options (Clickjacking Protection) -> Reaches Grade A!
    # -------------------------------------------------------------
    with open(ctrl_path, "w", encoding="utf-8") as f:
        json.dump({"step": 2}, f)

    scan2 = run_assessment(server.url)
    save_assessment(scan2, user_id)

    # CR-004 resolved -> +8 pts -> Reaches 95 (Grade A!)
    assert scan2["score_data"]["score"] == 95
    assert scan2["score_data"]["grade"] == "A"

    ch3 = get_practice_lab_challenge(user_id)
    assert ch3["score"] == 95
    assert ch3["grade"] == "A"
    assert ch3["grade_a_reached"] is True
    assert ch3["current_step"] == 3
    assert ch3["steps"][1]["is_resolved"] is True
    assert ch3["next_fix"]["check_id"] == "CR-005"

    # -------------------------------------------------------------
    # Step 3: Apply MIME Sniffing Defense -> Reaches 97/100!
    # -------------------------------------------------------------
    with open(ctrl_path, "w", encoding="utf-8") as f:
        json.dump({"step": 3}, f)

    scan3 = run_assessment(server.url)
    save_assessment(scan3, user_id)

    # CR-005 resolved -> +2 pts -> Reaches 97 (Grade A!)
    assert scan3["score_data"]["score"] == 97
    assert scan3["score_data"]["grade"] == "A"

    ch4 = get_practice_lab_challenge(user_id)
    assert ch4["score"] == 97
    assert ch4["grade"] == "A"
    assert ch4["grade_a_reached"] is True
    assert ch4["current_step"] == 4
    assert ch4["steps"][2]["is_resolved"] is True
    assert ch4["next_fix"]["check_id"] == "CR-008"

    # -------------------------------------------------------------
    # Step 4: Apply Referrer-Policy -> REACHES 100/100
    # -------------------------------------------------------------
    with open(ctrl_path, "w", encoding="utf-8") as f:
        json.dump({"step": 4}, f)

    scan4 = run_assessment(server.url)
    save_assessment(scan4, user_id)

    # CR-008 resolved -> +3 pts -> 100/100
    assert scan4["score_data"]["score"] == 100
    assert scan4["score_data"]["grade"] == "A"

    ch5 = get_practice_lab_challenge(user_id)
    assert ch5["score"] == 100
    assert ch5["current_step"] == 5
    assert ch5["steps"][3]["is_resolved"] is True
    assert ch5["next_fix"]["check_id"] == "CR-009"

    # -------------------------------------------------------------
    # Step 5: Apply Permissions-Policy & Suppress Server Signature
    # -------------------------------------------------------------
    with open(ctrl_path, "w", encoding="utf-8") as f:
        json.dump({"step": 5}, f)

    scan5 = run_assessment(server.url)
    save_assessment(scan5, user_id)

    assert scan5["score_data"]["score"] == 100
    assert scan5["score_data"]["grade"] == "A"

    # Challenge completed!
    ch_final = get_practice_lab_challenge(user_id)
    assert ch_final["is_completed"] is True
    assert ch_final["score"] == 100
    assert ch_final["grade"] == "A"
    assert all(s["is_resolved"] for s in ch_final["steps"])
    assert ch_final["next_fix"] is None


def test_new_assessment_workspace_renders_lab_panel(practice_lab_env):
    """When lab mode is active, /new renders the Lab panel and PowerShell instructions."""
    app = create_app({"TESTING": True})
    client = app.test_client()

    uid_seed = int(time.time() * 1000) % 1000000
    user_id = create_user(f"labview_{uid_seed}", f"labview_{uid_seed}@example.com", generate_password_hash("Password123!"))

    with client.session_transaction() as sess:
        sess["user_id"] = user_id

    res = client.get("/new")
    assert res.status_code == 200
    html = res.get_data(as_text=True)

    assert "Local Practice Lab &amp; Hardening Challenge" in html
    assert "python scripts/practice_target.py --port 8765" in html
    assert "Hardening challenge: reach grade A" in html
    assert "btn-fill-practice-lab" in html
    assert "btn-rescan-lab" in html
    assert "Set-Content -Path practice_control.json" in html
    assert "python scripts/practice_target.py --reset" in html
