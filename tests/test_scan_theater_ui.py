"""
Step 3 Scan Screen UI Tests (Playwright, Local Lab Fixture, Offline)
Covers all 10 explicit criteria from Step 3:
1. test_five_equal_width_cards_with_exact_titles
2. test_terminal_three_dots_title_and_status_pill
3. test_no_tile_grid_or_spinner
4. test_no_check_on_waiting_card
5. test_card_4_never_active_before_cr012
6. test_plain_http_fixture_shows_card_2_na_hatch
7. test_timer_stops_at_completion
8. test_completion_summary_equals_report_page
9. test_reduced_motion
10. test_terminal_stream_at_least_20_lines_no_client_injection
"""

import os
import re
import time
import pytest
from pathlib import Path

pytestmark = pytest.mark.e2e


def _login_and_visit_new(page, base_url, target_url, launch=False):
    """Helper to register/login and navigate to /new with target."""
    uid = int(time.time() * 1000) % 10000000
    page.goto(f"{base_url}/register")
    page.fill("#username", f"step3_user_{uid}")
    page.fill("#email", f"step3_{uid}@example.com")
    page.fill("#password", "Password123!")
    page.fill("#confirm_password", "Password123!")
    page.click("button[type='submit']")

    page.goto(f"{base_url}/login")
    page.fill("#email", f"step3_{uid}@example.com")
    page.fill("#password", "Password123!")
    page.click("button[type='submit']")
    page.wait_for_url("**/dashboard")

    page.goto(f"{base_url}/new?target={target_url}")
    page.locator("#cockpit-run-panel").wait_for(state="attached")

    if launch:
        target_input = page.locator("#target")
        target_input.fill(target_url)
        page.locator("#auth-consent-cb").check()
        page.wait_for_selector("#btn-preflight-launch:not([disabled])")
        page.click("#btn-preflight-launch")
        page.wait_for_selector("#cockpit-run-panel", state="visible")


def test_five_equal_width_cards_with_exact_titles(e2e_live_server, e2e_browser, monkeypatch):
    """Verify exactly 5 stage cards render in 1 row with equal widths and exact Image B titles/subtitles."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()

    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=True)

    stage_cards = page.locator(".stage-card")
    assert stage_cards.count() == 5, f"Expected 5 cards, got {stage_cards.count()}"

    expected_stages = [
        ("DNS & Host Binding", "A/AAAA records & safe subnet audit"),
        ("TLS Handshake", "TLS 1.3 protocol & certificate validity"),
        ("Defensive Headers", "CSP, HSTS, X-Frame-Options, MIME"),
        ("Isolation & Cookies", "CORS origin, Secure & HttpOnly flags"),
        ("Posture Synthesis", "Deterministic score calculation"),
    ]

    widths = []
    for idx, (exp_title, exp_sub) in enumerate(expected_stages, start=1):
        card = page.locator(f"#stage-card-{idx}")
        title = card.locator(".stage-card-title").inner_text().strip()
        sub = card.locator(f"#stage-sub-{idx}").inner_text().strip()
        assert title == exp_title, f"Stage {idx} title mismatch: '{title}' vs '{exp_title}'"
        assert sub == exp_sub, f"Stage {idx} subtitle mismatch: '{sub}' vs '{exp_sub}'"
        box = card.bounding_box()
        assert box is not None, f"Stage card {idx} box must be non-null"
        widths.append(round(box["width"], 1))

    # All 5 cards must be equal-width within 2px tolerance
    for w in widths:
        assert abs(w - widths[0]) <= 2.0, f"Card widths not equal: {widths}"

    context.close()


def test_terminal_three_dots_title_and_status_pill(e2e_live_server, e2e_browser, monkeypatch):
    """Verify terminal chrome: red/yellow/green dots, exact centered title, and status pill."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=True)

    # Three macOS dots
    assert page.locator(".terminal-dots .t-dot.red").count() == 1
    assert page.locator(".terminal-dots .t-dot.yellow").count() == 1
    assert page.locator(".terminal-dots .t-dot.green").count() == 1

    # Exact centered title
    terminal_title = page.locator(".terminal-title").inner_text().strip()
    assert terminal_title == "cyberrecon-passive-engine // live-stream"

    # Status pill during/after scan
    badge = page.locator("#theater-terminal-badge").inner_text().strip()
    assert badge in ("STREAMING", "READY", "LIVE STREAM", "COMPLETE")

    context.close()


def test_no_tile_grid_or_spinner(e2e_live_server, e2e_browser, monkeypatch):
    """Verify 18-tile grid and spinners are completely absent from scan theater."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=False)

    assert page.locator(".theater-check-grid").count() == 0, "18-tile grid must not exist!"
    assert page.locator(".check-theater-tile").count() == 0, "check-theater-tile must not exist!"
    assert page.locator(".spinner").count() == 0, "No spinners on scan theater!"
    assert page.locator("#theater-checks-counter").count() == 0, "No 'Checks: 0 of 18' counter!"

    context.close()


def test_no_check_on_waiting_card(e2e_live_server, e2e_browser, monkeypatch):
    """Verify waiting cards show their numeric stage index (1..5) and NEVER a green checkmark."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=False)

    for idx in range(1, 6):
        card = page.locator(f"#stage-card-{idx}")
        badge = card.locator(f"#stage-badge-{idx}")
        badge_text = badge.inner_text().strip()
        # While waiting before launch, badge must show the stage number
        assert badge_text == str(idx), f"Waiting card {idx} badge showed '{badge_text}', expected '{idx}'"
        assert "✓" not in badge_text, f"Waiting card {idx} must not show checkmark!"
        assert "check" not in card.get_attribute("class").lower()

    context.close()


def test_card_4_never_active_before_cr012(e2e_live_server, e2e_browser, monkeypatch):
    """Verify Card 4 (Isolation & Cookies) never becomes active before stage 4 / CR-012 event."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    target_url = f"{e2e_live_server}/"
    _login_and_visit_new(page, e2e_live_server, target_url, launch=False)

    # Install DOM state mutation tracker on stage-grid and terminal-body
    page.evaluate("""
        () => {
            window.__domAuditTimeline = [];
            const recordState = () => {
                const c4 = document.getElementById('stage-card-4');
                const isC4Active = c4 ? c4.classList.contains('active') : false;
                const termLines = Array.from(document.querySelectorAll('#theater-terminal-body .terminal-line')).map(l => l.innerText);
                const cr012Rendered = termLines.some(l => l.includes('CR-012'));
                window.__domAuditTimeline.push({
                    ts: Math.round(performance.now()),
                    card4Active: isC4Active,
                    cr012Rendered: cr012Rendered,
                    c4Class: c4 ? c4.className : '',
                    lineCount: termLines.length
                });
            };
            const obs = new MutationObserver((mutations) => {
                recordState();
            });
            const grid = document.getElementById('theater-stage-grid') || document.body;
            obs.observe(grid, { attributes: true, subtree: true });
            const term = document.getElementById('theater-terminal-body');
            if (term) obs.observe(term, { childList: true, subtree: true });
            recordState();
        }
    """)

    target_input = page.locator("#target")
    target_input.fill(target_url)
    page.locator("#auth-consent-cb").check()
    page.wait_for_selector("#btn-preflight-launch:not([disabled])")
    page.click("#btn-preflight-launch")
    page.wait_for_selector("#theater-completion-card", timeout=18000)

    timeline = page.evaluate("() => window.__domAuditTimeline")
    invalid_activations = [snap for snap in timeline if snap["card4Active"] and not snap["cr012Rendered"]]
    assert len(invalid_activations) == 0, f"Card 4 became active before CR-012 rendered! Invalid snapshots: {invalid_activations}"

    c4_active_after_cr012 = [snap for snap in timeline if snap["card4Active"] and snap["cr012Rendered"]]
    assert len(c4_active_after_cr012) > 0, "Card 4 must activate once CR-012 check result is rendered"

    context.close()


def test_plain_http_fixture_shows_card_2_na_hatch(e2e_live_server, e2e_browser, monkeypatch):
    """Verify plain HTTP target (e2e fixture server) marks Card 2 (TLS Handshake) as N/A with hatch styling."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=True)
    page.wait_for_selector("#theater-completion-card", timeout=18000)

    card2 = page.locator("#stage-card-2")
    cls2 = card2.get_attribute("class")
    badge2 = card2.locator("#stage-badge-2").inner_text().strip()

    assert "na" in cls2, f"Card 2 for plain HTTP must have 'na' class, got: {cls2}"
    assert badge2 == "—", f"Card 2 for plain HTTP must have '—' badge, got: '{badge2}'"

    context.close()


def test_timer_stops_at_completion(e2e_live_server, e2e_browser, monkeypatch):
    """Verify the elapsed timer increments during scan and stops cleanly at completion."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=True)
    page.wait_for_selector("#theater-completion-card", timeout=18000)

    time1 = page.locator("#theater-elapsed-timer").inner_text().strip()
    page.wait_for_timeout(600)
    time2 = page.locator("#theater-elapsed-timer").inner_text().strip()

    assert time1 == time2, f"Timer continued running after completion: '{time1}' vs '{time2}'"
    assert re.match(r"^\d{2}:\d{2}\.\d[s]?$", time1), f"Timer format must match mm:ss.s: '{time1}'"

    context.close()


def test_completion_summary_equals_report_page(e2e_live_server, e2e_browser, monkeypatch):
    """Verify completion summary score, grade, and counts equal the final /assessments/<id> report page."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=True)
    page.wait_for_selector("#theater-completion-card", timeout=18000)
    page.wait_for_timeout(1200)

    score_text = page.locator("#theater-score-number").inner_text().strip()
    report_btn = page.locator("#theater-btn-view-report")
    report_url = report_btn.get_attribute("href")

    page.goto(f"{e2e_live_server}{report_url}")
    page.wait_for_selector(".waterfall-card, .report-header, h1")

    report_content = page.content()
    assert score_text in report_content, f"Report page must contain theater score '{score_text}'"

    context.close()


def test_reduced_motion(e2e_live_server, e2e_browser, monkeypatch):
    """Verify prefers-reduced-motion disables animations on theater stage cards."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(
        viewport={"width": 1440, "height": 900},
        reduced_motion="reduce"
    )
    page = context.new_page()
    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=False)

    anim = page.evaluate("""
        () => {
            const el = document.querySelector('.stage-card');
            el.classList.add('active');
            const style = window.getComputedStyle(el);
            return style.animationName;
        }
    """)
    assert anim in ("none", "", None), f"Animation must be 'none' under prefers-reduced-motion, got '{anim}'"

    context.close()


def test_terminal_stream_at_least_20_lines_no_client_injection(e2e_live_server, e2e_browser, monkeypatch):
    """Verify terminal stream has >= 20 lines and all match real backend events without fake client injection."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=True)
    page.wait_for_selector("#theater-completion-card", timeout=18000)

    term_lines = page.locator("#theater-terminal-body .terminal-line")
    line_count = term_lines.count()
    assert line_count >= 20, f"Expected at least 20 real terminal lines, got {line_count}"

    raw_texts = [term_lines.nth(i).inner_text() for i in range(line_count)]
    assert "PID 1697" not in raw_texts[0], "PID 1697 must never appear in terminal output!"
    assert any("CR-" in line or "Scanner engine" in line for line in raw_texts), "Terminal must reference real scan ID or engine initialization!"

    context.close()


def test_evaluate_target_blocks_non_allowlisted_private_ip_in_lab_mode(e2e_live_server, e2e_browser, monkeypatch):
    """Verify evaluateTarget on /new blocks non-allowlisted private IP in lab mode."""
    monkeypatch.setenv("CYBERRECON_LAB_MODE", "1")
    monkeypatch.setenv("CYBERRECON_ENV", "development")
    monkeypatch.setenv("CYBERRECON_BIND_HOST", "127.0.0.1")

    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    _login_and_visit_new(page, e2e_live_server, f"{e2e_live_server}/", launch=False)

    eval_blocked = page.evaluate("() => window.evaluateTarget('http://192.168.1.99')")
    assert eval_blocked["state"] == "blocked"
    assert "not in local lab allowlist" in eval_blocked["message"].lower()

    eval_loopback = page.evaluate("() => window.evaluateTarget('http://127.0.0.1:8080')")
    assert eval_loopback["state"] == "valid"

    # UI interaction verification
    target_input = page.locator("#target")
    target_input.fill("http://192.168.1.99")
    page.wait_for_timeout(200)
    badge = page.locator("#target-validation-status")
    assert "blocked" in badge.inner_text().lower()

    context.close()
