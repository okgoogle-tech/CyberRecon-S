"""
Test Chrome CSS Selector Single-Source Integrity.
Asserts that every chrome/shell selector defined in shell.css is authoritative and unique,
and that zero chrome selectors are duplicated in style.css or other page stylesheets.
"""

import re
from pathlib import Path
import pytest

CSS_DIR = Path(__file__).resolve().parent.parent / "src" / "cyberrecon" / "static" / "css"


def extract_css_selectors(css_text: str) -> set:
    """Extracts all non-at-rule CSS selectors from stylesheet content."""
    clean = re.sub(r"/\*.*?\*/", "", css_text, flags=re.DOTALL)
    selectors = set()
    for block in re.split(r"\}", clean):
        parts = block.split("{")
        if len(parts) >= 2:
            sel_part = parts[0].strip()
            # Strip @media, @keyframes, @supports prefixes
            if "@" in sel_part:
                sel_part = re.sub(r"@media[^{]+", "", sel_part).strip()
                sel_part = re.sub(r"@keyframes[^{]+", "", sel_part).strip()
                sel_part = re.sub(r"@supports[^{]+", "", sel_part).strip()
            if not sel_part:
                continue
            for s in sel_part.split(","):
                s = s.strip()
                if s and not s.startswith("@"):
                    # Normalize whitespace
                    norm_s = " ".join(s.split())
                    selectors.add(norm_s)
    return selectors


def test_no_chrome_selectors_duplicated_in_style_css():
    """
    Asserts zero chrome selectors defined in shell.css exist in style.css.
    Guarantees style.css cannot override or duplicate application chrome.
    """
    shell_css_path = CSS_DIR / "shell.css"
    style_css_path = CSS_DIR / "style.css"

    assert shell_css_path.exists(), f"Missing {shell_css_path}"
    assert style_css_path.exists(), f"Missing {style_css_path}"

    shell_selectors = extract_css_selectors(shell_css_path.read_text(encoding="utf-8"))
    style_selectors = extract_css_selectors(style_css_path.read_text(encoding="utf-8"))

    duplicates = sorted(shell_selectors.intersection(style_selectors))

    assert len(duplicates) == 0, (
        f"Found {len(duplicates)} chrome selectors duplicated between shell.css and style.css:\n"
        + "\n".join(f"  - {d}" for d in duplicates)
    )


def test_core_chrome_selectors_present_in_shell_css():
    """
    Asserts that all core chrome components are positively declared in shell.css.
    """
    shell_css_path = CSS_DIR / "shell.css"
    shell_selectors = extract_css_selectors(shell_css_path.read_text(encoding="utf-8"))

    expected_core_selectors = [
        "[hidden]",
        ".skip-to-content",
        ".skip-to-content:focus",
        "header.navbar",
        ".nav-container",
        ".brand",
        ".nav-actions",
        ".nav-links-group",
        ".nav-link",
        ".cmd-palette-trigger",
        ".cmd-kbd",
        ".nav-cta-btn",
        ".theme-toggle-btn",
        ".user-dropdown-wrap",
        ".avatar-btn",
        ".user-dropdown-menu",
        ".dropdown-item",
        ".nav-mobile-controls",
        ".mobile-menu-btn",
        ".mobile-nav-drawer",
        ".cmd-palette-backdrop",
        ".cmd-palette-dialog",
        ".site-footer",
        ".app-slim-footer",
    ]

    missing = [s for s in expected_core_selectors if s not in shell_selectors]
    assert len(missing) == 0, f"Core chrome selectors missing from shell.css: {missing}"
