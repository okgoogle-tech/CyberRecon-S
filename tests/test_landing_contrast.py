"""
Playwright Test for WCAG AA Contrast Compliance on Landing Page:
Verifies computed colors from a real Chromium browser for:
- Pill text (.hero-pill)
- Subhead (.landing-subhead)
- Placeholder (#target::placeholder)
- Microcopy (.hero-microcopy)
- Links (.hero-microcopy a, .hero-preview-link)
in BOTH dark and light themes. Asserts contrast ratio >= 4.5:1.
"""

import pytest
import re

pytestmark = pytest.mark.e2e


def parse_rgb(rgb_str):
    nums = [float(x) for x in re.findall(r"[\d.]+", rgb_str)]
    if len(nums) >= 4:
        return nums[0], nums[1], nums[2], nums[3]
    elif len(nums) == 3:
        return nums[0], nums[1], nums[2], 1.0
    return 0.0, 0.0, 0.0, 1.0


def luminance(r, g, b):
    vals = []
    for c in [r, g, b]:
        sc = c / 255.0
        if sc <= 0.04045:
            vals.append(sc / 12.92)
        else:
            vals.append(((sc + 0.055) / 1.055) ** 2.4)
    return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]


def composite(fg_rgba, bg_rgba):
    r1, g1, b1, a1 = fg_rgba
    r2, g2, b2, a2 = bg_rgba
    r = a1 * r1 + (1.0 - a1) * r2
    g = a1 * g1 + (1.0 - a1) * g2
    b = a1 * b1 + (1.0 - a1) * b2
    a = a1 + a2 * (1.0 - a1)
    return r, g, b, a


def calc_contrast(fg_str, bg_str, base_bg_str="rgb(5, 8, 15)"):
    fg_rgba = parse_rgb(fg_str)
    bg_rgba = parse_rgb(bg_str)
    base_rgba = parse_rgb(base_bg_str)

    # Composite bg over solid canvas base if transparent
    if bg_rgba[3] < 1.0:
        effective_bg = composite(bg_rgba, base_rgba)
    else:
        effective_bg = bg_rgba

    # Composite fg over effective background if transparent
    if fg_rgba[3] < 1.0:
        effective_fg = composite(fg_rgba, effective_bg)
    else:
        effective_fg = fg_rgba

    l1 = luminance(effective_fg[0], effective_fg[1], effective_fg[2])
    l2 = luminance(effective_bg[0], effective_bg[1], effective_bg[2])
    high = max(l1, l2)
    low = min(l1, l2)
    return (high + 0.05) / (low + 0.05)


def test_landing_wcag_aa_contrast(e2e_live_server, e2e_browser):
    for theme in ["dark", "light"]:
        context = e2e_browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        page.set_default_timeout(10000)

        try:
            # Pre-set theme in localStorage so the page loads directly with the intended theme
            page.add_init_script(f"localStorage.setItem('cyberrecon-theme', '{theme}');")
            page.goto(f"{e2e_live_server}/", wait_until="domcontentloaded")
            page.wait_for_selector("#target")
            page.wait_for_selector("#hero-preview-link")

            # Get computed colors directly from real Chromium browser
            colors = page.evaluate("""() => {
                const body = document.body;
                const pill = document.querySelector('.hero-pill');
                const subhead = document.querySelector('.landing-subhead');
                const target = document.querySelector('#target');
                const microcopy = document.querySelector('.hero-microcopy');
                const microLink = document.querySelector('.hero-microcopy a');
                const previewLink = document.querySelector('#hero-preview-link') || document.querySelector('.hero-preview-link');
                const inputPill = document.querySelector('#input-pill-wrap');

                const getBg = (el) => {
                    let cur = el;
                    while (cur) {
                        const bg = window.getComputedStyle(cur).backgroundColor;
                        if (bg && bg !== 'rgba(0, 0, 0, 0)' && bg !== 'transparent') return bg;
                        cur = cur.parentElement;
                    }
                    return window.getComputedStyle(document.body).backgroundColor;
                };

                const placeholderStyle = window.getComputedStyle(target, '::placeholder');

                return {
                    body_bg: window.getComputedStyle(body).backgroundColor,
                    pill_fg: window.getComputedStyle(pill).color,
                    pill_bg: getBg(pill),
                    subhead_fg: window.getComputedStyle(subhead).color,
                    subhead_bg: getBg(subhead),
                    placeholder_fg: placeholderStyle.color,
                    placeholder_bg: getBg(target),
                    microcopy_fg: window.getComputedStyle(microcopy).color,
                    microcopy_bg: getBg(microcopy),
                    microLink_fg: window.getComputedStyle(microLink).color,
                    microLink_bg: getBg(microLink),
                    previewLink_fg: window.getComputedStyle(previewLink).color,
                    previewLink_bg: getBg(previewLink),
                };
            }""")

            body_bg = colors["body_bg"]
            if "rgba(0, 0, 0, 0)" in body_bg or "transparent" in body_bg:
                body_bg = "rgb(248, 250, 252)" if theme == "light" else "rgb(7, 13, 22)"

            # 1. Pill Text Contrast
            pill_bg = colors["pill_bg"] if colors["pill_bg"] != "rgba(0, 0, 0, 0)" else body_bg
            pill_contrast = calc_contrast(colors["pill_fg"], pill_bg, body_bg)
            assert pill_contrast >= 4.5, f"[{theme}] Hero pill contrast failed AA: {pill_contrast:.2f}:1 (fg: {colors['pill_fg']}, bg: {pill_bg})"

            # 2. Subhead Contrast
            subhead_bg = colors["subhead_bg"] if colors["subhead_bg"] != "rgba(0, 0, 0, 0)" else body_bg
            subhead_contrast = calc_contrast(colors["subhead_fg"], subhead_bg, body_bg)
            assert subhead_contrast >= 4.5, f"[{theme}] Subhead contrast failed AA: {subhead_contrast:.2f}:1 (fg: {colors['subhead_fg']}, bg: {subhead_bg})"

            # 3. Placeholder Contrast
            input_bg = colors["placeholder_bg"] if colors["placeholder_bg"] != "rgba(0, 0, 0, 0)" else body_bg
            placeholder_contrast = calc_contrast(colors["placeholder_fg"], input_bg, body_bg)
            assert placeholder_contrast >= 4.5, f"[{theme}] Placeholder contrast failed AA: {placeholder_contrast:.2f}:1 (fg: {colors['placeholder_fg']}, bg: {input_bg})"

            # 4. Microcopy Text Contrast
            micro_bg = colors["microcopy_bg"] if colors["microcopy_bg"] != "rgba(0, 0, 0, 0)" else body_bg
            micro_contrast = calc_contrast(colors["microcopy_fg"], micro_bg, body_bg)
            assert micro_contrast >= 4.5, f"[{theme}] Microcopy contrast failed AA: {micro_contrast:.2f}:1 (fg: {colors['microcopy_fg']}, bg: {micro_bg})"

            # 5. Microcopy Link Contrast
            link_bg = colors["microLink_bg"] if colors["microLink_bg"] != "rgba(0, 0, 0, 0)" else body_bg
            link_contrast = calc_contrast(colors["microLink_fg"], link_bg, body_bg)
            assert link_contrast >= 4.5, f"[{theme}] Microcopy link contrast failed AA: {link_contrast:.2f}:1 (fg: {colors['microLink_fg']}, bg: {link_bg})"

            # 6. Preview Link Contrast
            preview_bg = colors["previewLink_bg"] if colors["previewLink_bg"] != "rgba(0, 0, 0, 0)" else body_bg
            preview_contrast = calc_contrast(colors["previewLink_fg"], preview_bg, body_bg)
            assert preview_contrast >= 4.5, f"[{theme}] Preview link contrast failed AA: {preview_contrast:.2f}:1 (fg: {colors['previewLink_fg']}, bg: {preview_bg})"

        finally:
            context.close()
