"""
Batch A Readability & Foundation Tests:
1. Validates plain_why, plain_fix, and human_severity for all 18 security checks in CHECK_REGISTRY.
2. Validates SEVERITY_HUMAN_LABELS mapping (High="Fix now", Medium="Fix soon", Low="Fix when you can", Info="Good to know").
3. Validates removal of generic remediation placeholder copy.
4. Validates Jinja template filters (thousands, time_ago, human_severity).
5. E2E Playwright audit validating ZERO visible text elements under 12px across all primary pages.
"""

import pytest
import datetime
from cyberrecon.scanner.scoring import CHECK_REGISTRY, CHECK_BY_ID, SEVERITY_HUMAN_LABELS


def test_check_registry_plain_language_and_human_severity():
    """All 18 checks must have plain_why, plain_fix, and human_severity populated."""
    assert len(CHECK_REGISTRY) == 18, f"Expected 18 checks, found {len(CHECK_REGISTRY)}"

    expected_labels = {
        "High": "Fix now",
        "Medium": "Fix soon",
        "Low": "Fix when you can",
        "Info": "Good to know",
    }
    for k, v in expected_labels.items():
        assert SEVERITY_HUMAN_LABELS[k] == v

    for check in CHECK_REGISTRY:
        cid = check["id"]
        assert "plain_why" in check and check["plain_why"].strip(), f"{cid} missing plain_why"
        assert "plain_fix" in check and check["plain_fix"].strip(), f"{cid} missing plain_fix"
        assert "human_severity" in check, f"{cid} missing human_severity"

        # Validate human severity corresponds to technical severity
        expected_hs = expected_labels.get(check["severity"], "Good to know")
        assert check["human_severity"] == expected_hs, f"{cid} human_severity mismatch: {check['human_severity']} != {expected_hs}"

        # Zero repeated boilerplate
        assert "Resolves defensive security configuration gap" not in check["plain_why"], f"{cid} plain_why has placeholder"
        assert "Resolves defensive security configuration gap" not in check["plain_fix"], f"{cid} plain_fix has placeholder"


def test_storage_recommended_actions_plain_text():
    """Verify CHECK_BY_ID in storage matches CHECK_REGISTRY and has no placeholder copy."""
    assert len(CHECK_BY_ID) == 18
    for cid, check in CHECK_BY_ID.items():
        assert check["plain_why"].strip()
        assert check["plain_fix"].strip()
        assert "Resolves defensive security configuration gap" not in check["plain_why"]


def test_jinja_template_filters(client):
    """Verify thousands, time_ago, and human_severity filters registered in app."""
    app = client.application
    assert "thousands" in app.jinja_env.filters
    assert "time_ago" in app.jinja_env.filters
    assert "human_severity" in app.jinja_env.filters

    thousands_fn = app.jinja_env.filters["thousands"]
    time_ago_fn = app.jinja_env.filters["time_ago"]
    human_sev_fn = app.jinja_env.filters["human_severity"]

    assert thousands_fn(1234) == "1,234"
    assert thousands_fn(1000000) == "1,000,000"
    assert thousands_fn("12345") == "12,345"
    assert thousands_fn(0) == "0"

    now = datetime.datetime.now(datetime.timezone.utc)
    just_now = (now - datetime.timedelta(seconds=20)).isoformat()
    mins_ago = (now - datetime.timedelta(minutes=15)).isoformat()
    days_ago = (now - datetime.timedelta(days=2)).isoformat()

    assert "just now" in time_ago_fn(just_now)
    assert "15 minute" in time_ago_fn(mins_ago)
    assert "2 day" in time_ago_fn(days_ago)

    assert human_sev_fn("High") == "Fix now"
    assert human_sev_fn("Medium") == "Fix soon"
    assert human_sev_fn("Low") == "Fix when you can"
    assert human_sev_fn("Info") == "Good to know"


@pytest.mark.e2e
def test_zero_sub_12px_elements_across_pages(e2e_live_server, e2e_browser):
    """Verify that zero visible leaf text elements have a computed font-size under 12px."""
    import sys
    context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()

    # Pre-register and login a test user for authenticated routes
    email = "batch_a_user@example.com"
    password = "BatchAPassword123!"
    page.goto(f"{e2e_live_server}/register")
    page.fill("#email", email)
    page.fill("#password", password)
    page.click("button[type=submit]")
    page.wait_for_timeout(400)

    audit_js = """() => {
        let evaluatedCount = 0;
        const smallEls = [];
        const allEls = document.querySelectorAll('*');
        for (let el of allEls) {
            const style = window.getComputedStyle(el);
            if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') continue;

            const tagName = el.tagName.toLowerCase();
            const hasDirectText = Array.from(el.childNodes).some(n => n.nodeType === Node.TEXT_NODE && n.textContent.trim().length > 0);
            const isFormText = (tagName === 'input' || tagName === 'textarea' || tagName === 'select' || tagName === 'button');
            const isSvgText = (tagName === 'text' || tagName === 'tspan');

            const beforeStyle = window.getComputedStyle(el, '::before');
            const hasBefore = beforeStyle && beforeStyle.content && beforeStyle.content !== 'none' && beforeStyle.content !== '""' && beforeStyle.content.trim() !== '';
            const afterStyle = window.getComputedStyle(el, '::after');
            const hasAfter = afterStyle && afterStyle.content && afterStyle.content !== 'none' && afterStyle.content !== '""' && afterStyle.content.trim() !== '';

            if (hasDirectText || isFormText || isSvgText || hasBefore || hasAfter) {
                evaluatedCount++;
                const fs = parseFloat(style.fontSize);
                const sel = el.id ? ('#' + el.id) : (el.className && typeof el.className === 'string' ? ('.' + el.className.trim().split(/\\s+/)[0]) : el.tagName.toLowerCase());

                if (fs < 12.0) {
                    smallEls.push({
                        tag: el.tagName,
                        selector: sel,
                        text: (el.value || el.textContent || '').trim().substring(0, 40),
                        fontSize: fs,
                    });
                }
                if (hasBefore) {
                    const bfs = parseFloat(beforeStyle.fontSize);
                    if (bfs < 12.0) {
                        smallEls.push({
                            tag: el.tagName + '::before',
                            selector: sel + '::before',
                            text: beforeStyle.content,
                            fontSize: bfs,
                        });
                    }
                }
                if (hasAfter) {
                    const afs = parseFloat(afterStyle.fontSize);
                    if (afs < 12.0) {
                        smallEls.push({
                            tag: el.tagName + '::after',
                            selector: sel + '::after',
                            text: afterStyle.content,
                            fontSize: afs,
                        });
                    }
                }
            }
        }
        return {
            totalEvaluated: evaluatedCount,
            violations: smallEls
        };
    }"""

    results_table = []

    # Routes to audit (Public logged-out)
    public_routes = [
        "/",
        "/about",
        "/privacy",
        "/terms",
        "/login",
        "/register",
    ]

    for route in public_routes:
        page.goto(f"{e2e_live_server}{route}", wait_until="domcontentloaded")
        page.wait_for_timeout(300)
        audit_res = page.evaluate(audit_js)
        violations = audit_res["violations"]
        total_eval = audit_res["totalEvaluated"]
        selectors_str = ", ".join(v["selector"] for v in violations) if violations else "None (Clean)"
        results_table.append({
            "route": route,
            "state": "Logged-out",
            "evaluated": total_eval,
            "below_12px": len(violations),
            "selectors": selectors_str
        })
        assert len(violations) == 0, f"Public route '{route}' had {len(violations)} sub-12px elements: {violations[:5]}"

    # Authenticate user
    page.goto(f"{e2e_live_server}/login")
    page.fill("#email", email)
    page.fill("#password", password)
    page.click("button[type=submit]")
    page.wait_for_timeout(400)

    # Routes to audit (Authenticated + all dashboard tabs & targets)
    auth_routes = [
        "/dashboard",
        "/dashboard?tab=findings",
        "/dashboard?tab=targets",
        "/dashboard?tab=activity",
        "/targets",
        "/history",
        "/compare",
        "/settings",
        "/new",
    ]

    for route in auth_routes:
        page.goto(f"{e2e_live_server}{route}", wait_until="domcontentloaded")
        page.wait_for_timeout(300)
        audit_res = page.evaluate(audit_js)
        violations = audit_res["violations"]
        total_eval = audit_res["totalEvaluated"]
        selectors_str = ", ".join(v["selector"] for v in violations) if violations else "None (Clean)"
        results_table.append({
            "route": route,
            "state": "Logged-in",
            "evaluated": total_eval,
            "below_12px": len(violations),
            "selectors": selectors_str
        })
        assert len(violations) == 0, f"Authenticated route '{route}' had {len(violations)} sub-12px elements: {violations[:5]}"

    context.close()

    # Print raw results table verbatim
    sys.stdout.write("\n" + "=" * 105 + "\n")
    sys.stdout.write(f"{'Route':<28} | {'State':<12} | {'Elements Evaluated':<20} | {'Below 12px':<12} | {'Selectors'}\n")
    sys.stdout.write("-" * 105 + "\n")
    for r in results_table:
        sys.stdout.write(f"{r['route']:<28} | {r['state']:<12} | {r['evaluated']:<20} | {r['below_12px']:<12} | {r['selectors']}\n")
    sys.stdout.write("=" * 105 + "\n\n")
    sys.stdout.flush()
