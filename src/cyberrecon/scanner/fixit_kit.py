"""
CyberRecon Fix-it Kit (Hardened Security Headers & Config Generator)
Generates hardened, framework-specific deployment snippets directly from the
canonical Check Registry (scoring.py CHECK_REGISTRY).

Supported Stacks:
1. Nginx (snippets/cyberrecon-security-headers.conf for HTTPS server block)
2. Apache (.htaccess / httpd.conf with mod_headers & mod_rewrite)
3. Express (Node.js with helmet middleware, verified on Helmet v7/v8)
4. Next.js (headers() config in next.config.js)
5. Vercel (vercel.json headers, strict valid JSON)
6. Netlify (_headers file, comments at column 0)
7. Cloudflare Pages (_headers file, comments at column 0)
"""

from __future__ import annotations
import json
import re
import shlex
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from .scoring import CHECK_BY_ID, CHECK_REGISTRY

STACK_DOCUMENTATION = {
    "nginx": "https://nginx.org/en/docs/http/ngx_http_headers_module.html",
    "apache": "https://httpd.apache.org/docs/current/mod/mod_headers.html",
    "express": "https://helmetjs.github.io/",
    "nextjs": "https://nextjs.org/docs/app/api-reference/next-config-js/headers",
    "vercel": "https://vercel.com/docs/projects/project-configuration#headers",
    "netlify": "https://docs.netlify.com/routing/headers/",
    "cloudflare": "https://developers.cloudflare.com/pages/configuration/headers/",
}

STACK_METADATA: Dict[str, Dict[str, str]] = {
    "nginx": {
        "label": "Nginx",
        "filename": "cyberrecon-security-headers.conf",
        "traditional_filename": "snippets/cyberrecon-security-headers.conf",
        "download_filename": "cyberrecon-security-headers.conf",
        "language": "nginx",
        "docs_url": STACK_DOCUMENTATION["nginx"],
    },
    "apache": {
        "label": "Apache",
        "filename": ".htaccess",
        "traditional_filename": ".htaccess",
        "download_filename": ".htaccess",
        "language": "apache",
        "docs_url": STACK_DOCUMENTATION["apache"],
    },
    "express": {
        "label": "Express (helmet)",
        "filename": "security-headers.js",
        "traditional_filename": "security-headers.js",
        "download_filename": "security-headers.js",
        "language": "javascript",
        "docs_url": STACK_DOCUMENTATION["express"],
    },
    "nextjs": {
        "label": "Next.js",
        "filename": "next.config.js",
        "traditional_filename": "next.config.js",
        "download_filename": "next.config.js",
        "language": "javascript",
        "docs_url": STACK_DOCUMENTATION["nextjs"],
    },
    "vercel": {
        "label": "Vercel",
        "filename": "vercel.json",
        "traditional_filename": "vercel.json",
        "download_filename": "vercel.json",
        "language": "json",
        "docs_url": STACK_DOCUMENTATION["vercel"],
    },
    "netlify": {
        "label": "Netlify",
        "filename": "_headers",
        "traditional_filename": "_headers",
        "download_filename": "_headers",
        "language": "text",
        "docs_url": STACK_DOCUMENTATION["netlify"],
    },
    "cloudflare": {
        "label": "Cloudflare Pages (_headers)",
        "filename": "_headers",
        "traditional_filename": "_headers",
        "download_filename": "_headers",
        "language": "text",
        "docs_url": STACK_DOCUMENTATION["cloudflare"],
    },
}

STACK_ALIASES: Dict[str, str] = {
    "nginx": "nginx",
    "apache": "apache",
    "httpd": "apache",
    ".htaccess": "apache",
    "express": "express",
    "express (helmet)": "express",
    "helmet": "express",
    "node": "express",
    "next": "nextjs",
    "next.js": "nextjs",
    "nextjs": "nextjs",
    "vercel": "vercel",
    "vercel.json": "vercel",
    "netlify": "netlify",
    "_headers": "netlify",
    "cloudflare": "cloudflare",
    "cloudflare pages": "cloudflare",
    "cloudflare-pages": "cloudflare",
    "cloudflare_pages": "cloudflare",
    "cf pages": "cloudflare",
    "cf": "cloudflare",
}


STACK_FILENAMES = {
    "nginx": "cyberrecon-security-headers.conf",
    "apache": ".htaccess",
    "express": "security-headers.js",
    "nextjs": "next.config.js",
    "vercel": "vercel.json",
    "netlify": "_headers",
    "cloudflare": "_headers",
}

STACK_DISPLAY_NAMES = {
    "nginx": "Nginx",
    "apache": "Apache",
    "express": "Express (Helmet)",
    "nextjs": "Next.js",
    "vercel": "Vercel",
    "netlify": "Netlify",
    "cloudflare": "Cloudflare Pages",
}

STACK_VERIFY_COMMANDS = {
    "nginx": "nginx -t",
    "apache": "apachectl configtest",
    "express": "node --check security-headers.js",
    "nextjs": "node --check next.config.js",
    "vercel": "python -m json.tool vercel.json",
    "netlify": "npx netlify-cli dev (or check syntax against Netlify _headers parser)",
    "cloudflare": "npx wrangler pages dev",
}


def normalize_stack_name(stack: Optional[str]) -> Optional[str]:
    if stack is None or not str(stack).strip():
        return "nginx"
    key = str(stack).strip().lower()
    return STACK_ALIASES.get(key, None)

def extract_host(target_url: str) -> str:
    if not target_url:
        return "example.com"
    raw = target_url.strip()
    without_scheme = re.sub(r"^https?://", "", raw)
    return without_scheme.rstrip("/") or "example.com"


def is_plain_http_target(target_url: str) -> bool:
    if not target_url:
        return False
    return target_url.strip().lower().startswith("http://")


def get_finding_codes(findings: Any) -> Set[str]:
    codes: Set[str] = set()
    for f in findings or []:
        if isinstance(f, str):
            codes.add(f.strip().upper())
        elif isinstance(f, dict):
            c = f.get("finding_code") or f.get("check_id") or f.get("id") or ""
            if c:
                codes.add(str(c).strip().upper())
    return codes


def build_cautions_dict() -> Dict[str, str]:
    return {
        "hsts_preload": "HSTS Preload is irreversible for months across all subdomains. Only enable after thorough testing with max-age=300 first.",
        "coop": "Cross-Origin Opener Policy isolates your browsing context group. May break OAuth popups or cross-window communication.",
        "corp": "Cross-Origin Resource Policy restricts which origins can read assets. May block CDN images or external embeds if misconfigured.",
        "coep": "Cross-Origin Embedder Policy requires all subresources to opt-in with CORP or CORS. External scripts without credentials will fail to load.",
    }


def generate_fixit_kit(
    target: str,
    findings: List[Dict[str, Any]],
    stack: str = "nginx",
    include_all: bool = False,
    enforce_csp: bool = False,
    enable_hsts_preload: bool = False,
    enable_coop: bool = False,
    enable_corp: bool = False,
    enable_coep: bool = False,
    csp_report_endpoint: Optional[str] = None,
    date_str: Optional[str] = None,
    https_enabled: Optional[bool] = None,
) -> Dict[str, Any]:
    stk = normalize_stack_name(stack)
    host = extract_host(target)

    if not date_str:
        date_str = datetime.now(timezone.utc).strftime("%d %b %Y")

    if https_enabled is not None:
        is_http = not https_enabled
    else:
        is_http = is_plain_http_target(target)

    finding_codes = get_finding_codes(findings)

    # Determine which headers to include
    want_https_redirect = is_http or ("CR-001" in finding_codes)
    want_hsts = include_all or ("CR-002" in finding_codes)
    if is_http:
        want_hsts = False  # HSTS must never be sent over plain HTTP (RFC 6797)

    want_csp = include_all or ("CR-003" in finding_codes) or ("CR-011" in finding_codes)
    want_clickjacking = include_all or ("CR-004" in finding_codes)
    want_sniffing = include_all or ("CR-005" in finding_codes)
    want_server_banner = include_all or ("CR-006" in finding_codes)
    want_tech_info = include_all or ("CR-007" in finding_codes)
    want_referrer = include_all or ("CR-008" in finding_codes) or ("CR-010" in finding_codes)
    want_permissions = include_all or ("CR-009" in finding_codes)
    want_cors = include_all or ("CR-012" in finding_codes)
    want_coop = enable_coop or ("CR-013" in finding_codes)
    want_corp = enable_corp or ("CR-014" in finding_codes)
    want_coep = enable_coep or ("CR-015" in finding_codes)
    want_cookies = include_all or ("CR-016" in finding_codes) or ("CR-017" in finding_codes) or ("CR-018" in finding_codes)

    # Validate report endpoint if passed
    clean_report_endpoint: Optional[str] = None
    if csp_report_endpoint:
        ep = csp_report_endpoint.strip()
        if ep.startswith("/") or ep.startswith("https://"):
            clean_report_endpoint = ep

    # Call platform generator
    if stk == "nginx":
        content = _generate_nginx(
            host=host,
            date_str=date_str,
            want_https_redirect=want_https_redirect,
            want_hsts=want_hsts,
            enable_hsts_preload=enable_hsts_preload,
            want_csp=want_csp,
            enforce_csp=enforce_csp,
            want_clickjacking=want_clickjacking,
            want_sniffing=want_sniffing,
            want_server_banner=want_server_banner,
            want_tech_info=want_tech_info,
            want_referrer=want_referrer,
            want_permissions=want_permissions,
            want_cors=want_cors,
            want_coop=want_coop,
            want_corp=want_corp,
            want_coep=want_coep,
            want_cookies=want_cookies,
            csp_report_endpoint=clean_report_endpoint,
        )
    elif stk == "apache":
        content = _generate_apache(
            host=host,
            date_str=date_str,
            want_https_redirect=want_https_redirect,
            want_hsts=want_hsts,
            enable_hsts_preload=enable_hsts_preload,
            want_csp=want_csp,
            enforce_csp=enforce_csp,
            want_clickjacking=want_clickjacking,
            want_sniffing=want_sniffing,
            want_server_banner=want_server_banner,
            want_tech_info=want_tech_info,
            want_referrer=want_referrer,
            want_permissions=want_permissions,
            want_cors=want_cors,
            want_coop=want_coop,
            want_corp=want_corp,
            want_coep=want_coep,
            want_cookies=want_cookies,
            csp_report_endpoint=clean_report_endpoint,
        )
    elif stk == "express":
        content = _generate_express(
            host=host,
            date_str=date_str,
            want_https_redirect=want_https_redirect,
            want_hsts=want_hsts,
            enable_hsts_preload=enable_hsts_preload,
            want_csp=want_csp,
            enforce_csp=enforce_csp,
            want_clickjacking=want_clickjacking,
            want_sniffing=want_sniffing,
            want_server_banner=want_server_banner,
            want_tech_info=want_tech_info,
            want_referrer=want_referrer,
            want_permissions=want_permissions,
            want_cors=want_cors,
            want_coop=want_coop,
            want_corp=want_corp,
            want_coep=want_coep,
            want_cookies=want_cookies,
            csp_report_endpoint=clean_report_endpoint,
        )
    elif stk == "nextjs":
        content = _generate_nextjs(
            host=host,
            date_str=date_str,
            want_https_redirect=want_https_redirect,
            want_hsts=want_hsts,
            enable_hsts_preload=enable_hsts_preload,
            want_csp=want_csp,
            enforce_csp=enforce_csp,
            want_clickjacking=want_clickjacking,
            want_sniffing=want_sniffing,
            want_referrer=want_referrer,
            want_permissions=want_permissions,
            want_cors=want_cors,
            want_coop=want_coop,
            want_corp=want_corp,
            want_coep=want_coep,
            csp_report_endpoint=clean_report_endpoint,
        )
    elif stk == "vercel":
        content = _generate_vercel(
            host=host,
            date_str=date_str,
            want_https_redirect=want_https_redirect,
            want_hsts=want_hsts,
            enable_hsts_preload=enable_hsts_preload,
            want_csp=want_csp,
            enforce_csp=enforce_csp,
            want_clickjacking=want_clickjacking,
            want_sniffing=want_sniffing,
            want_referrer=want_referrer,
            want_permissions=want_permissions,
            want_cors=want_cors,
            want_coop=want_coop,
            want_corp=want_corp,
            want_coep=want_coep,
            csp_report_endpoint=clean_report_endpoint,
        )
    else:  # netlify or cloudflare
        content = _generate_headers_file(
            platform=stk,
            host=host,
            date_str=date_str,
            want_https_redirect=want_https_redirect,
            want_hsts=want_hsts,
            enable_hsts_preload=enable_hsts_preload,
            want_csp=want_csp,
            enforce_csp=enforce_csp,
            want_clickjacking=want_clickjacking,
            want_sniffing=want_sniffing,
            want_referrer=want_referrer,
            want_permissions=want_permissions,
            want_cors=want_cors,
            want_coop=want_coop,
            want_corp=want_corp,
            want_coep=want_coep,
            csp_report_endpoint=clean_report_endpoint,
        )

    verify_curls = _generate_verify_curls(
        host=host,
        want_hsts=want_hsts,
        want_csp=want_csp,
        enforce_csp=enforce_csp,
        want_clickjacking=want_clickjacking,
        want_sniffing=want_sniffing,
        want_server_banner=want_server_banner,
        want_tech_info=want_tech_info,
        want_referrer=want_referrer,
        want_permissions=want_permissions,
    )

    opts = {
        "include_all": include_all,
        "enforce_csp": enforce_csp,
        "enable_hsts_preload": enable_hsts_preload,
        "enable_coop": enable_coop,
        "enable_corp": enable_corp,
        "enable_coep": enable_coep,
        "csp_report_endpoint": clean_report_endpoint,
        "is_http": is_http,
    }

    return {
        "stack": stk,
        "stack_name": STACK_DISPLAY_NAMES[stk],
        "filename": STACK_FILENAMES[stk],
        "content": content,
        "docs_url": STACK_DOCUMENTATION[stk],
        "stack_docs_url": STACK_DOCUMENTATION[stk],
        "verify_command": STACK_VERIFY_COMMANDS[stk],
        "verify_curls": verify_curls,
        "verify_commands": verify_curls,
        "options": opts,
        "toggles": opts,
        "cautions": build_cautions_dict(),
    }


# ==============================================================================
# STACK GENERATORS
# ==============================================================================

def _generate_nginx(
    host: str,
    date_str: str,
    want_https_redirect: bool,
    want_hsts: bool,
    enable_hsts_preload: bool,
    want_csp: bool,
    enforce_csp: bool,
    want_clickjacking: bool,
    want_sniffing: bool,
    want_server_banner: bool,
    want_tech_info: bool,
    want_referrer: bool,
    want_permissions: bool,
    want_cors: bool,
    want_coop: bool,
    want_corp: bool,
    want_coep: bool,
    want_cookies: bool,
    csp_report_endpoint: Optional[str] = None,
) -> str:
    lines: List[str] = [
        f"# Generated by CyberRecon for {host} on {date_str}",
        "# Review before deploying",
        f"# Documentation: {STACK_DOCUMENTATION['nginx']}",
        "#",
        "# Save as /etc/nginx/snippets/cyberrecon-security-headers.conf and add:",
        "#     include snippets/cyberrecon-security-headers.conf;",
        "# inside your existing HTTPS server { } block.",
        "#",
        "# Note: add_header directives are inherited from the parent block only if there are no add_header directives defined in the current block.",
        "# Note: Strict-Transport-Security (HSTS) must NEVER be sent over plain HTTP (RFC 6797).",
        "# HTTP/2 Note: In Nginx >= 1.25.1, enable HTTP/2 with 'http2 on;' in your server block.",
        "# (Docs: https://nginx.org/en/docs/http/ngx_http_v2_module.html#http2)",
        "",
    ]

    if want_https_redirect:
        lines.extend([
            "# ------------------------------------------------------------------------------",
            "# HTTP to HTTPS Redirect (Place inside your port 80 server block):",
            "# Note: Obtain and configure TLS certificates before enabling HTTPS redirection.",
            f"# redirect on your port 80 server block: return 301 https://$host$request_uri;",
            "# ------------------------------------------------------------------------------",
            "",
        ])

    body_lines: List[str] = []

    if want_server_banner:
        body_lines.extend([
            "# Suppress web server version details in response headers (CR-006 - CWE-200)",
            "server_tokens off;",
            "",
        ])

    if want_tech_info:
        body_lines.extend([
            "# Hide backend application framework identification headers (CR-007 - CWE-200)",
            "proxy_hide_header X-Powered-By;",
            "",
        ])

    if want_hsts:
        preload_flag = "; preload" if enable_hsts_preload else ""
        body_lines.extend([
            "# Enforce HTTPS connections exclusively with HSTS (CR-002 - CWE-319)",
            f'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains{preload_flag}" always;',
            "",
        ])

    if want_clickjacking:
        body_lines.extend([
            "# Prevent clickjacking attacks by forbidding iframe embedding (CR-004 - CWE-1021)",
            'add_header X-Frame-Options "DENY" always;',
            "",
        ])

    if want_sniffing:
        body_lines.extend([
            "# Prevent MIME-type sniffing (CR-005 - CWE-79 / CWE-16)",
            'add_header X-Content-Type-Options "nosniff" always;',
            "",
        ])

    if want_referrer:
        body_lines.extend([
            "# Protect user privacy by trimming referrer information across origins (CR-008/CR-010 - CWE-200)",
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
            "",
        ])

    if want_permissions:
        body_lines.extend([
            "# Restrict browser hardware APIs (camera, microphone, geolocation) (CR-009)",
            'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
            "",
        ])

    if want_csp:
        csp_header = "Content-Security-Policy" if enforce_csp else "Content-Security-Policy-Report-Only"
        report_clause = f" report-uri {csp_report_endpoint};" if csp_report_endpoint else ""
        csp_policy = f"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';{report_clause}"
        mode_note = "Enforcing" if enforce_csp else "Report-Only (safe default - reports violations without blocking traffic)"
        body_lines.extend([
            f"# Content Security Policy ({mode_note}) (CR-003/CR-011 - CWE-79)",
        ])
        if not enforce_csp:
            body_lines.append("# Note: 'frame-ancestors' is ignored in Content-Security-Policy-Report-Only per CSP Level 3 spec and MDN (https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors). Framing protection is enforced via X-Frame-Options.")
        body_lines.extend([
            f'add_header {csp_header} "{csp_policy}" always;',
            "",
        ])

    if want_cors:
        body_lines.extend([
            "# Cross-Origin Resource Sharing (CR-012 - Wildcard CORS):",
            "# If a wildcard (*) was observed, replace * with the specific origins that need access:",
            '# add_header Access-Control-Allow-Origin "https://trusted.example.com" always;',
            '# add_header Vary "Origin" always;',
            "",
        ])

    if want_coop:
        body_lines.extend([
            "# Cross-Origin Opener Policy: Isolate top-level browsing context group (CR-013)",
            'add_header Cross-Origin-Opener-Policy "same-origin" always;',
            "",
        ])

    if want_corp:
        body_lines.extend([
            "# Cross-Origin Resource Policy: Restrict cross-origin read access (CR-014)",
            'add_header Cross-Origin-Resource-Policy "same-origin" always;',
            "",
        ])

    if want_coep:
        body_lines.extend([
            "# Cross-Origin Embedder Policy: Require all subresources to opt-in with CORP/CORS (CR-015)",
            'add_header Cross-Origin-Embedder-Policy "require-corp" always;',
            "",
        ])

    if not body_lines:
        lines.append("# No header changes needed for the selected findings.")
    else:
        lines.extend(body_lines)

    return "\n".join(lines).rstrip() + "\n"


def _generate_apache(
    host: str,
    date_str: str,
    want_https_redirect: bool,
    want_hsts: bool,
    enable_hsts_preload: bool,
    want_csp: bool,
    enforce_csp: bool,
    want_clickjacking: bool,
    want_sniffing: bool,
    want_server_banner: bool,
    want_tech_info: bool,
    want_referrer: bool,
    want_permissions: bool,
    want_cors: bool,
    want_coop: bool,
    want_corp: bool,
    want_coep: bool,
    want_cookies: bool,
    csp_report_endpoint: Optional[str] = None,
) -> str:
    lines: List[str] = [
        f"# Generated by CyberRecon for {host} on {date_str}",
        "# Review before deploying",
        f"# Documentation: {STACK_DOCUMENTATION['apache']}",
        "# Note: Apache mod_headers must be enabled (a2enmod headers && systemctl reload apache2)",
        "",
    ]

    if want_https_redirect:
        lines.extend([
            "# Redirect HTTP traffic to HTTPS (Transport Security - CWE-319)",
            "RewriteEngine On",
            "    # For direct connections:",
            "    RewriteCond %{HTTPS} off",
            "    RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
            "    # Variant for reverse proxies and CDNs (e.g. AWS ALB, Cloudflare):",
            "    # Caution: enable only when behind a trusted proxy to prevent redirect loops.",
            "    # RewriteCond %{HTTP:X-Forwarded-Proto} !https",
            "    # RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
            "",
        ])

    if want_server_banner:
        lines.extend([
            "# Server banner suppression (CWE-200)",
            "# In main httpd.conf: ServerTokens Prod",
            "",
        ])

    headers_lines: List[str] = []

    if want_tech_info:
        headers_lines.append("    # Hide backend application framework identification headers (CR-007 - CWE-200)")
        headers_lines.append("    Header unset X-Powered-By")

    if want_hsts:
        preload_flag = "; preload" if enable_hsts_preload else ""
        headers_lines.append(f'    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains{preload_flag}"')

    if want_clickjacking:
        headers_lines.append('    Header always set X-Frame-Options "DENY"')

    if want_sniffing:
        headers_lines.append('    Header always set X-Content-Type-Options "nosniff"')

    if want_referrer:
        headers_lines.append('    Header always set Referrer-Policy "strict-origin-when-cross-origin"')

    if want_permissions:
        headers_lines.append('    Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"')

    if want_csp:
        csp_header = "Content-Security-Policy" if enforce_csp else "Content-Security-Policy-Report-Only"
        report_clause = f" report-uri {csp_report_endpoint};" if csp_report_endpoint else ""
        csp_policy = f"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';{report_clause}"
        if not enforce_csp:
            headers_lines.append("    # Note: 'frame-ancestors' is ignored in Content-Security-Policy-Report-Only per CSP Level 3 spec and MDN (https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/frame-ancestors). Framing protection is enforced via X-Frame-Options.")
        headers_lines.append(f'    Header always set {csp_header} "{csp_policy}"')

    if want_cors:
        headers_lines.extend([
            "    # Cross-Origin Resource Sharing (CR-012 - Wildcard CORS):",
            "    # If a wildcard (*) was observed, replace * with the specific origins that need access:",
            '    # Header always set Access-Control-Allow-Origin "https://trusted.example.com"',
            '    # Header always set Vary "Origin"',
        ])

    if want_coop:
        headers_lines.append('    Header always set Cross-Origin-Opener-Policy "same-origin"')

    if want_corp:
        headers_lines.append('    Header always set Cross-Origin-Resource-Policy "same-origin"')

    if want_coep:
        headers_lines.append('    Header always set Cross-Origin-Embedder-Policy "require-corp"')

    if want_cookies:
        headers_lines.extend([
            "    # Cookie Security Flags (CR-016/017/018)",
            "    # Note: Prefer setting cookie security attributes directly in your application code.",
            '    <If "%{HTTPS} == \'on\'">',
            '        Header edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"',
            '    </If>',
        ])

    if headers_lines:
        lines.append("<IfModule mod_headers.c>")
        lines.extend(headers_lines)
        lines.append("</IfModule>")
    else:
        lines.append("# No header changes needed for the selected findings.")

    return "\n".join(lines).rstrip() + "\n"


def _generate_express(
    host: str,
    date_str: str,
    want_https_redirect: bool,
    want_hsts: bool,
    enable_hsts_preload: bool,
    want_csp: bool,
    enforce_csp: bool,
    want_clickjacking: bool,
    want_sniffing: bool,
    want_server_banner: bool,
    want_tech_info: bool,
    want_referrer: bool,
    want_permissions: bool,
    want_cors: bool,
    want_coop: bool,
    want_corp: bool,
    want_coep: bool,
    want_cookies: bool,
    csp_report_endpoint: Optional[str] = None,
) -> str:
    helmet_needed = (
        want_csp or want_hsts or want_clickjacking or want_sniffing or
        want_referrer or want_coop or want_corp or want_coep
    )

    lines: List[str] = [
        "/**",
        f" * Generated by CyberRecon for {host} on {date_str}",
        " * Review before deploying",
        f" * Documentation: {STACK_DOCUMENTATION['express']}",
        " *",
        " * Verified against Helmet v7 / v8 (https://helmetjs.github.io/).",
        " * Note: Helmet enables enforcing Content-Security-Policy and HSTS by default;",
        " * explicit false values ensure unchecked protections are not activated unexpectedly.",
        " */",
        "",
    ]

    if helmet_needed:
        lines.extend([
            "const helmet = require('helmet');",
            "",
        ])

    lines.extend([
        "function configureSecurityHeaders(app) {",
        "  // If behind a reverse proxy or CDN (e.g. AWS ALB, Cloudflare, Nginx),",
        "  // enable trust proxy to prevent redirect loops and allow secure cookie checks:",
        "  // app.set('trust proxy', 1);",
        "",
    ])

    if want_https_redirect:
        lines.extend([
            "  // Redirect HTTP traffic to HTTPS (Transport Security - CWE-319)",
            "  app.use((req, res, next) => {",
            "    if (req.secure || req.headers['x-forwarded-proto'] === 'https') return next();",
            "    res.redirect(301, 'https://' + req.headers.host + req.url);",
            "  });",
            "",
        ])

    if want_tech_info:
        lines.extend([
            "  // Suppress backend framework attribution header (CR-007 - CWE-200)",
            "  app.disable('x-powered-by');",
            "",
        ])

    if helmet_needed:
        helmet_opts: List[str] = []

        # Explicit CSP config: false if not wanted; otherwise configured with directive list matching Nginx
        if want_csp:
            report_clause = f", reportUri: '{csp_report_endpoint}'" if csp_report_endpoint else ""
            directives_str = (
                "directives: { "
                "defaultSrc: [\"'self'\"], "
                "scriptSrc: [\"'self'\"], "
                "styleSrc: [\"'self'\"], "
                "imgSrc: [\"'self'\", \"data:\"], "
                "fontSrc: [\"'self'\"], "
                "objectSrc: [\"'none'\"], "
                "baseUri: [\"'self'\"], "
                "frameAncestors: [\"'none'\"]"
                + report_clause + " }"
            )
            if enforce_csp:
                helmet_opts.append(f"    contentSecurityPolicy: {{ {directives_str} }},")
            else:
                helmet_opts.append(f"    contentSecurityPolicy: {{ reportOnly: true, {directives_str} }},")
        else:
            helmet_opts.append("    contentSecurityPolicy: false, // Helmet enables enforcing CSP by default; set false when unchecked")

        # Explicit HSTS config: false if not wanted; otherwise configured
        if want_hsts:
            preload_code = ", preload: true" if enable_hsts_preload else ""
            helmet_opts.append(f"    hsts: process.env.NODE_ENV === 'production' ? {{ maxAge: 31536000, includeSubDomains: true{preload_code} }} : false,")
        else:
            helmet_opts.append("    hsts: false, // Helmet enables HSTS by default; set false when unchecked or over plain HTTP")

        if want_clickjacking:
            helmet_opts.append("    frameguard: { action: 'deny' },")

        if want_sniffing:
            helmet_opts.append("    noSniff: true,")

        if want_referrer:
            helmet_opts.append("    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },")

        if want_coop:
            helmet_opts.append("    crossOriginOpenerPolicy: { policy: 'same-origin' },")
        else:
            helmet_opts.append("    crossOriginOpenerPolicy: false,")

        if want_corp:
            helmet_opts.append("    crossOriginResourcePolicy: { policy: 'same-origin' },")
        else:
            helmet_opts.append("    crossOriginResourcePolicy: false,")

        if want_coep:
            helmet_opts.append("    crossOriginEmbedderPolicy: true,")
        else:
            helmet_opts.append("    crossOriginEmbedderPolicy: false,")

        lines.append("  app.use(")
        lines.append("    helmet({")
        lines.extend(helmet_opts)
        lines.append("    })")
        lines.append("  );")

    if want_cors:
        lines.extend([
            "",
            "  // Cross-Origin Resource Sharing (CR-012 - Wildcard CORS):",
            "  // If a wildcard (*) was observed, replace * with the specific origins that need access:",
            "  // const cors = require('cors');",
            "  // app.use(cors({ origin: 'https://trusted.example.com', credentials: true }));",
        ])

    if want_permissions:
        lines.extend([
            "",
            "  // Permissions-Policy header",
            "  app.use((req, res, next) => {",
            "    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');",
            "    next();",
            "  });",
        ])

    if want_cookies:
        lines.extend([
            "",
            "  // Ensure cookies use Secure, HttpOnly, and SameSite attributes in session setup:",
            "  // app.use(session({ cookie: { secure: true, httpOnly: true, sameSite: 'lax' } }));",
        ])

    lines.extend([
        "}",
        "",
        "module.exports = { configureSecurityHeaders };",
    ])

    return "\n".join(lines).rstrip() + "\n"


def _generate_nextjs(
    host: str,
    date_str: str,
    want_https_redirect: bool,
    want_hsts: bool,
    enable_hsts_preload: bool,
    want_csp: bool,
    enforce_csp: bool,
    want_clickjacking: bool,
    want_sniffing: bool,
    want_referrer: bool,
    want_permissions: bool,
    want_cors: bool,
    want_coop: bool,
    want_corp: bool,
    want_coep: bool,
    csp_report_endpoint: Optional[str] = None,
) -> str:
    lines: List[str] = [
        "/**",
        f" * Generated by CyberRecon for {host} on {date_str}",
        " * Review before deploying",
        f" * Documentation: {STACK_DOCUMENTATION['nextjs']}",
        " */",
        "",
        "/** @type {import('next').NextConfig} */",
        "const nextConfig = {",
    ]

    if want_https_redirect:
        lines.extend([
            "  async redirects() {",
            "    return [",
            "      {",
            "        source: '/:path*',",
            "        has: [{ type: 'header', key: 'x-forwarded-proto', value: 'http' }],",
            f"        destination: 'https://{host}/:path*',",
            "        permanent: true,",
            "      },",
            "    ];",
            "  },",
        ])

    lines.extend([
        "  async headers() {",
        "    return [",
        "      {",
        "        source: '/(.*)',",
        "        headers: [",
    ])

    header_objs: List[str] = []

    if want_hsts:
        preload_flag = "; preload" if enable_hsts_preload else ""
        header_objs.append(f"          {{ key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains{preload_flag}' }},")

    if want_clickjacking:
        header_objs.append("          { key: 'X-Frame-Options', value: 'DENY' },")

    if want_sniffing:
        header_objs.append("          { key: 'X-Content-Type-Options', value: 'nosniff' },")

    if want_referrer:
        header_objs.append("          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },")

    if want_permissions:
        header_objs.append("          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },")

    if want_csp:
        csp_header = "Content-Security-Policy" if enforce_csp else "Content-Security-Policy-Report-Only"
        report_clause = f" report-uri {csp_report_endpoint};" if csp_report_endpoint else ""
        csp_policy = f"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';{report_clause}"
        header_objs.append(f'          {{ key: "{csp_header}", value: "{csp_policy}" }},')

    if want_coop:
        header_objs.append("          { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' },")

    if want_corp:
        header_objs.append("          { key: 'Cross-Origin-Resource-Policy', value: 'same-origin' },")

    if want_coep:
        header_objs.append("          { key: 'Cross-Origin-Embedder-Policy', value: 'require-corp' },")

    if want_cors:
        lines.extend([
            "  // Cross-Origin Resource Sharing (CR-012 - Wildcard CORS):",
            "  // If a wildcard (*) was observed, replace * with the specific origins that need access.",
        ])

    if header_objs:
        lines.extend(header_objs)
        lines.extend([
            "        ],",
            "      },",
            "    ];",
            "  },",
            "};",
            "",
            "module.exports = nextConfig;",
        ])
    else:
        if not want_https_redirect:
            lines = [
                "/**",
                f" * Generated by CyberRecon for {host} on {date_str}",
                " * Review before deploying",
                f" * Documentation: {STACK_DOCUMENTATION['nextjs']}",
                " */",
                "",
                "/** @type {import('next').NextConfig} */",
                "const nextConfig = {",
                "  // No header changes needed for the selected findings.",
                "};",
                "",
                "module.exports = nextConfig;",
            ]
        else:
            lines.extend([
                "        ],",
                "      },",
                "    ];",
                "  },",
                "};",
                "",
                "module.exports = nextConfig;",
            ])

    return "\n".join(lines).rstrip() + "\n"


def _generate_vercel(
    host: str,
    date_str: str,
    want_https_redirect: bool,
    want_hsts: bool,
    enable_hsts_preload: bool,
    want_csp: bool,
    enforce_csp: bool,
    want_clickjacking: bool,
    want_sniffing: bool,
    want_referrer: bool,
    want_permissions: bool,
    want_cors: bool,
    want_coop: bool,
    want_corp: bool,
    want_coep: bool,
    csp_report_endpoint: Optional[str] = None,
) -> str:
    headers_list: List[Dict[str, str]] = []

    if want_hsts:
        preload_flag = "; preload" if enable_hsts_preload else ""
        headers_list.append({
            "key": "Strict-Transport-Security",
            "value": f"max-age=31536000; includeSubDomains{preload_flag}",
        })

    if want_clickjacking:
        headers_list.append({
            "key": "X-Frame-Options",
            "value": "DENY",
        })

    if want_sniffing:
        headers_list.append({
            "key": "X-Content-Type-Options",
            "value": "nosniff",
        })

    if want_referrer:
        headers_list.append({
            "key": "Referrer-Policy",
            "value": "strict-origin-when-cross-origin",
        })

    if want_permissions:
        headers_list.append({
            "key": "Permissions-Policy",
            "value": "camera=(), microphone=(), geolocation=()",
        })

    if want_csp:
        csp_header = "Content-Security-Policy" if enforce_csp else "Content-Security-Policy-Report-Only"
        report_clause = f" report-uri {csp_report_endpoint};" if csp_report_endpoint else ""
        csp_policy = f"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';{report_clause}"
        headers_list.append({
            "key": csp_header,
            "value": csp_policy,
        })

    if want_coep:
        headers_list.append({
            "key": "Cross-Origin-Embedder-Policy",
            "value": "require-corp",
        })

    config_dict: Dict[str, Any] = {
        "$schema": "https://openapi.vercel.sh/vercel.json",
    }

    # Note: Vercel automatically redirects all plain HTTP requests to HTTPS at the edge with 308 Permanent Redirect.
    # Docs: https://vercel.com/docs/edge-network/encryption#automatic-https-redirect
    if headers_list:
        config_dict["headers"] = [
            {
                "source": "/(.*)",
                "headers": headers_list,
            }
        ]

    # Return strict, valid JSON with zero comments
    return json.dumps(config_dict, indent=2) + "\n"


def _generate_headers_file(
    platform: str,
    host: str,
    date_str: str,
    want_https_redirect: bool,
    want_hsts: bool,
    enable_hsts_preload: bool,
    want_csp: bool,
    enforce_csp: bool,
    want_clickjacking: bool,
    want_sniffing: bool,
    want_referrer: bool,
    want_permissions: bool,
    want_cors: bool,
    want_coop: bool,
    want_corp: bool,
    want_coep: bool,
    csp_report_endpoint: Optional[str] = None,
) -> str:
    platform_name = "Netlify" if platform == "netlify" else "Cloudflare Pages"
    docs_url = STACK_DOCUMENTATION["netlify"] if platform == "netlify" else STACK_DOCUMENTATION["cloudflare"]

    lines: List[str] = [
        f"# Generated by CyberRecon for {host} on {date_str}",
        "# Review before deploying",
        f"# Documentation: {docs_url}",
        "#",
        f"# Save as _headers in your {platform_name} publish directory.",
        "# Note: All comments must start with # at the beginning of a line (never indented inside rules).",
    ]

    if platform == "cloudflare":
        lines.append("# _headers for Cloudflare Pages (or configure HTTP Response Headers via dashboard Transform Rules)")
    else:
        lines.append("# _headers for Netlify")

    lines.append("")

    if want_https_redirect:
        lines.extend([
            f"# Note: {platform_name} automatically enforces HTTPS redirection at the edge for custom domains.",
            "",
        ])

    header_rules: List[str] = []

    if want_hsts:
        preload_flag = "; preload" if enable_hsts_preload else ""
        header_rules.append(f"  Strict-Transport-Security: max-age=31536000; includeSubDomains{preload_flag}")

    if want_clickjacking:
        header_rules.append("  X-Frame-Options: DENY")

    if want_sniffing:
        header_rules.append("  X-Content-Type-Options: nosniff")

    if want_referrer:
        header_rules.append("  Referrer-Policy: strict-origin-when-cross-origin")

    if want_permissions:
        header_rules.append("  Permissions-Policy: camera=(), microphone=(), geolocation=()")

    if want_csp:
        csp_header = "Content-Security-Policy" if enforce_csp else "Content-Security-Policy-Report-Only"
        report_clause = f" report-uri {csp_report_endpoint};" if csp_report_endpoint else ""
        csp_policy = f"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';{report_clause}"
        header_rules.append(f"  {csp_header}: {csp_policy}")

    if want_coop:
        header_rules.append("  Cross-Origin-Opener-Policy: same-origin")

    if want_corp:
        header_rules.append("  Cross-Origin-Resource-Policy: same-origin")

    if want_coep:
        header_rules.append("  Cross-Origin-Embedder-Policy: require-corp")

    if want_cors:
        lines.extend([
            "# Cross-Origin Resource Sharing (CR-012 - Wildcard CORS):",
            "# If a wildcard (*) was observed, replace * with the specific origins that need access.",
            "",
        ])

    if not header_rules:
        lines.append("# No header changes needed for the selected findings.")
    else:
        lines.append("/*")
        lines.extend(header_rules)

    return "\n".join(lines).rstrip() + "\n"


def _generate_verify_curls(
    host: str,
    want_hsts: bool,
    want_csp: bool,
    enforce_csp: bool,
    want_clickjacking: bool,
    want_sniffing: bool,
    want_server_banner: bool,
    want_tech_info: bool,
    want_referrer: bool,
    want_permissions: bool,
) -> List[Dict[str, str]]:
    curls: List[Dict[str, str]] = []
    safe_target = f"https://{shlex.quote(host)}"
    base = f"curl -sI {safe_target}"

    if want_hsts:
        c = f"{base} | grep -i strict-transport-security"
        curls.append({
            "check": "HSTS",
            "cmd": c,
            "command": c,
            "expected": "strict-transport-security: max-age=31536000; includeSubDomains",
            "doc_url": CHECK_BY_ID.get("CR-002", {}).get("doc_url", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"),
        })
    if want_clickjacking:
        c = f"{base} | grep -i x-frame-options"
        curls.append({
            "check": "Clickjacking (X-Frame-Options)",
            "cmd": c,
            "command": c,
            "expected": "x-frame-options: DENY",
            "doc_url": CHECK_BY_ID.get("CR-004", {}).get("doc_url", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"),
        })
    if want_sniffing:
        c = f"{base} | grep -i x-content-type-options"
        curls.append({
            "check": "MIME-Type Sniffing (nosniff)",
            "cmd": c,
            "command": c,
            "expected": "x-content-type-options: nosniff",
            "doc_url": CHECK_BY_ID.get("CR-005", {}).get("doc_url", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"),
        })
    if want_referrer:
        c = f"{base} | grep -i referrer-policy"
        curls.append({
            "check": "Referrer-Policy",
            "cmd": c,
            "command": c,
            "expected": "referrer-policy: strict-origin-when-cross-origin",
            "doc_url": CHECK_BY_ID.get("CR-008", {}).get("doc_url", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"),
        })
    if want_permissions:
        c = f"{base} | grep -i permissions-policy"
        curls.append({
            "check": "Permissions-Policy",
            "cmd": c,
            "command": c,
            "expected": "permissions-policy: camera=(), microphone=(), geolocation=()",
            "doc_url": CHECK_BY_ID.get("CR-009", {}).get("doc_url", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"),
        })
    if want_csp:
        hdr = "content-security-policy" if enforce_csp else "content-security-policy-report-only"
        c = f"{base} | grep -i {hdr}"
        curls.append({
            "check": "CSP",
            "cmd": c,
            "command": c,
            "expected": f"{hdr}: default-src 'self'...",
            "doc_url": CHECK_BY_ID.get("CR-003", {}).get("doc_url", "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"),
        })
    if want_server_banner:
        c = f"{base} | grep -i '^server:'"
        curls.append({
            "check": "Server Banner Suppression",
            "cmd": c,
            "command": c,
            "expected": "(Should show generic token or no version number)",
            "doc_url": CHECK_BY_ID.get("CR-006", {}).get("doc_url", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Server"),
        })
    if want_tech_info:
        c = f"{base} | grep -i '^x-powered-by:'"
        curls.append({
            "check": "Powered-By Suppression",
            "cmd": c,
            "command": c,
            "expected": "(Header should not appear)",
            "doc_url": CHECK_BY_ID.get("CR-007", {}).get("doc_url", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Server"),
        })
    return curls
