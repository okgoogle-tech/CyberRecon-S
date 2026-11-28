"""
CyberRecon Posture Scoring and Security Check Registry Engine.

Version: v1.1-diminishing
Calculates deterministic security posture scores (0-100), letter grades,
and category breakdowns strictly derived from real passive assessment findings.
Uses diminishing returns per severity and category caps so that minor findings
do not disproportionately penalize overall posture.
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional, Tuple

SCORE_VERSION = "v1.2-unencrypted-cap"

# =========================================================
# SEVERITY WEIGHTS & DIMINISHING RETURNS
# =========================================================

# Diminishing penalties per severity:
# High: 20 pts (e.g. plain HTTP without TLS)
# Medium: 8 pts (1st), 6 pts (2nd), 4 pts (3rd+)
# Low: 3 pts (1st), 2 pts (2nd), 1 pt (3rd+)
# Info: 0 pts (Informational only)
# Pass: 0 pts
SEVERITY_TIERS: Dict[str, List[int]] = {
    "High": [20, 15, 10], # default to last value for subsequent
    "Medium": [8, 6, 4],
    "Low": [3, 2, 1],
    "Info": [0],
}

SEVERITY_HUMAN_LABELS: Dict[str, str] = {
    "High": "Fix now",
    "Medium": "Fix soon",
    "Low": "Fix when you can",
    "Info": "Good to know",
    "Informational": "Good to know",
}

CANONICAL_CATEGORIES: List[str] = [
    "Transport Security",
    "Browser Security",
    "Privacy and Browser Security",
    "Cross-Origin Security",
    "Information Disclosure",
    "Session Security",
]

CATEGORY_CAPS: Dict[str, int] = {
    "Transport Security": 25,
    "Browser Security": 35,
    "Privacy and Browser Security": 15,
    "Cross-Origin Security": 15,
    "Information Disclosure": 10,
    "Session Security": 20,
}

GRADE_THRESHOLDS: List[Tuple[int, str, str]] = [
    (90, "A", "Optimal Posture"),
    (80, "B", "Good Posture"),
    (70, "C", "Fair Posture"),
    (60, "D", "Elevated Risk"),
    (0, "F", "Critical Deficiencies"),
]

# Standard Canonical Assessment Categories (Identity mapping across all 6 categories)
CATEGORY_MAPPING: Dict[str, str] = {cat: cat for cat in CANONICAL_CATEGORIES}

# Real 18 Canonical Security Checks in the Registry (No check emits Critical)
CHECK_REGISTRY: List[Dict[str, Any]] = [
    {
        "id": "CR-001",
        "name": "HTTPS Not Enabled",
        "category": "Transport Security",
        "high_level_category": "Transport Security",
        "severity": "High",
        "human_severity": "Fix now",
        "plain_why": "Connections are unencrypted. Traffic is transmitted in plaintext, so anyone on the local network or Wi-Fi can observe credentials or modify data in transit.",
        "plain_fix": "Enable TLS encryption and redirect all plain HTTP traffic to HTTPS with a permanent 301 redirect.",
        "cwe": "CWE-319",
        "owasp": "OWASP A02:2021 Cryptographic Failures",
        "why_it_matters": "Traffic delivered without HTTPS is transmitted in plaintext, exposing session credentials, tokens, and data to interception, eavesdropping, and on-path manipulation.",
        "how_evaluated": "Verifies whether the final assessed URL uses TLS encryption (https://) and that plain HTTP traffic is redirected.",
        "context_note": "Unencrypted HTTP leaves network communication vulnerable to sniffing and machine-in-the-middle tampering.",
        "before_you_apply": "Obtain a valid TLS certificate from Let's Encrypt or your certificate authority before updating server configuration.",
        "caveat": "",
        "verify_the_fix": "curl -sI http://example.com | grep -i 'location: https://'",
        "remediation": {
            "nginx": "server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}",
            "apache": "<VirtualHost *:80>\n    ServerName example.com\n    Redirect permanent / https://example.com/\n</VirtualHost>",
            "express": "app.use((req, res, next) => {\n    if (req.secure || req.headers['x-forwarded-proto'] === 'https') return next();\n    res.redirect(301, 'https://' + req.headers.host + req.url);\n});",
        },
    },
    {
        "id": "CR-002",
        "name": "HSTS Header Missing or Disabled",
        "category": "Transport Security",
        "high_level_category": "Transport Security",
        "severity": "Medium",
        "human_severity": "Fix soon",
        "plain_why": "Without HSTS, the browser is not told to require HTTPS. An attacker on the local network could downgrade future connections to unencrypted HTTP.",
        "plain_fix": "Add the Strict-Transport-Security header with max-age set to at least 1 year (31536000 seconds) and includeSubDomains.",
        "cwe": "CWE-319",
        "owasp": "OWASP A02:2021 Cryptographic Failures",
        "why_it_matters": "HTTP Strict Transport Security (HSTS) prevents SSL-stripping man-in-the-middle attacks by forcing browsers to connect only via HTTPS.",
        "how_evaluated": "Checks for the presence of the Strict-Transport-Security response header and verifies max-age is greater than 0.",
        "context_note": "Some domains are protected by browser preload lists even without this header. CyberRecon does not check preload status.",
        "before_you_apply": "Verify that all subdomains support HTTPS before deploying includeSubDomains. Do not submit to HSTS preload lists until fully tested.",
        "caveat": "Once HSTS is enabled, browsers will strictly refuse connections if SSL certificates expire or fail validation.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'strict-transport-security'",
        "remediation": {
            "nginx": "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n# Optional: add 'preload' only after testing all subdomains and verifying HTTPS.",
            "apache": "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n# Optional: add 'preload' only after testing all subdomains and verifying HTTPS.",
            "express": "const helmet = require('helmet');\napp.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true, preload: false }));",
        },
    },
    {
        "id": "CR-003",
        "name": "Content Security Policy Missing",
        "category": "Browser Security",
        "high_level_category": "Browser Security",
        "severity": "Medium",
        "human_severity": "Fix soon",
        "plain_why": "No policy tells the browser which scripts may run. If an attacker ever injects a script, nothing stops it.",
        "plain_fix": "Add the Content-Security-Policy header defining trusted script, style, and API connect sources.",
        "cwe": "CWE-693",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "CSP restricts script, style, and object execution sources, providing defense-in-depth against Cross-Site Scripting (XSS) and data injection.",
        "how_evaluated": "Checks for an enforced Content-Security-Policy response header.",
        "context_note": "A Content Security Policy restricts which scripts, styles, and external assets the browser is permitted to execute.",
        "before_you_apply": "Audit all third-party scripts, styles, and inline event handlers. Test your policy using Content-Security-Policy-Report-Only first.",
        "caveat": "A strict CSP will block inline scripts and unauthorized third-party widgets unless nonces, hashes, or trusted domains are configured.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'content-security-policy'",
        "remediation": {
            "nginx": "# Recommended: test in Report-Only mode first to detect breaks without blocking:\nadd_header Content-Security-Policy-Report-Only \"default-src 'self'; script-src 'self'; style-src 'self'; report-uri /csp-report;\" always;\n# Enforce when verified:\n# add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self';\" always;",
            "apache": "# Recommended: test in Report-Only mode first:\nHeader always set Content-Security-Policy-Report-Only \"default-src 'self'; script-src 'self'; style-src 'self'; report-uri /csp-report;\"\n# Enforce when verified:\n# Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self';\"",
            "express": "// Recommended: test in Report-Only mode first:\nconst helmet = require('helmet');\napp.use(helmet.contentSecurityPolicy({ reportOnly: true, directives: { defaultSrc: [\"'self'\"], scriptSrc: [\"'self'\"], styleSrc: [\"'self'\"] } }));",
        },
    },
    {
        "id": "CR-004",
        "name": "Clickjacking Protection Missing",
        "category": "Browser Security",
        "high_level_category": "Browser Security",
        "severity": "Medium",
        "human_severity": "Fix soon",
        "plain_why": "Without framing restrictions, an external site could embed this page in a hidden frame and trick visitors into clicking buttons they did not intend to click.",
        "plain_fix": "Add the X-Frame-Options: DENY header or configure the Content-Security-Policy frame-ancestors directive.",
        "cwe": "CWE-1021",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Without framing restrictions, malicious sites can embed the application in an invisible iframe to trick users into unintended clicks.",
        "how_evaluated": "Checks for X-Frame-Options (DENY or SAMEORIGIN) or CSP frame-ancestors directive.",
        "context_note": "Clickjacking framing attacks trick users into activating hidden interface elements embedded in cross-origin frames.",
        "before_you_apply": "Check whether legitimate partners or internal services need to embed your application within an iframe.",
        "caveat": "",
        "verify_the_fix": "curl -sI https://example.com | grep -Ei 'x-frame-options|frame-ancestors'",
        "remediation": {
            "nginx": "add_header X-Frame-Options \"DENY\" always;\n# Or in CSP:\nadd_header Content-Security-Policy \"frame-ancestors 'none';\" always;",
            "apache": "Header always set X-Frame-Options \"DENY\"",
            "express": "const helmet = require('helmet');\napp.use(helmet.frameguard({ action: 'deny' }));",
        },
    },
    {
        "id": "CR-005",
        "name": "MIME Sniffing Protection Missing",
        "category": "Browser Security",
        "high_level_category": "Browser Security",
        "severity": "Low",
        "human_severity": "Fix when you can",
        "plain_why": "Browsers may inspect response bodies and interpret user-uploaded files, such as images or text, as executable scripts or HTML if the MIME type is misunderstood.",
        "plain_fix": "Add the X-Content-Type-Options: nosniff header to prevent browsers from guessing MIME types.",
        "cwe": "CWE-693",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Prevents browsers from interpreting user-uploaded non-executable files (like images) as HTML/JavaScript.",
        "how_evaluated": "Checks for X-Content-Type-Options: nosniff header.",
        "context_note": "MIME-sniffing behavior in browsers can lead to script execution if a server responds with ambiguous or text-based content types for untrusted data.",
        "before_you_apply": "Ensure all static assets and user uploads are served with their correct Content-Type header.",
        "caveat": "",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'x-content-type-options: nosniff'",
        "remediation": {
            "nginx": "add_header X-Content-Type-Options \"nosniff\" always;",
            "apache": "Header always set X-Content-Type-Options \"nosniff\"",
            "express": "const helmet = require('helmet');\napp.use(helmet.noSniff());",
        },
    },
    {
        "id": "CR-006",
        "name": "Web Server Information Disclosed",
        "category": "Information Disclosure",
        "high_level_category": "Information Disclosure",
        "severity": "Info",
        "human_severity": "Good to know",
        "plain_why": "Reveals the server software. Exposing brand and version details gives unnecessary reconnaissance information that helps target known software flaws.",
        "plain_fix": "Turn off server signature tokens in your web server settings (e.g. server_tokens off in Nginx).",
        "cwe": "CWE-200",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Revealing the web server brand and exact version string helps attackers target known CVE vulnerabilities.",
        "how_evaluated": "Examines the Server header for specific version and product names.",
        "context_note": "Detailed server banners allow automated vulnerability scanners to map vulnerable software versions without active probing.",
        "before_you_apply": "Verify that your reverse proxy or load balancer does not re-inject default server tokens.",
        "caveat": "",
        "verify_the_fix": "curl -sI https://example.com | grep -i '^server:'",
        "remediation": {
            "nginx": "server_tokens off;",
            "apache": "ServerTokens Prod\nServerSignature Off",
            "express": "// Express does not emit a Server header by default; Server headers originate from upstream reverse proxies or CDNs.\n// Configure server tokens on the upstream proxy (e.g. server_tokens off in Nginx).",
        },
    },
    {
        "id": "CR-007",
        "name": "Technology Information Disclosed",
        "category": "Information Disclosure",
        "high_level_category": "Information Disclosure",
        "severity": "Low",
        "human_severity": "Fix when you can",
        "plain_why": "Reveals backend frameworks and technologies in response headers, giving extra reconnaissance details that help target framework-specific behaviors.",
        "plain_fix": "Remove or suppress the X-Powered-By response header in your web or application server configuration.",
        "cwe": "CWE-200",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Reveals backend frameworks (PHP, Express, ASP.NET) via X-Powered-By, facilitating targeted exploits.",
        "how_evaluated": "Checks for X-Powered-By or X-AspNet-Version response headers.",
        "context_note": "X-Powered-By reveals framework implementation details that should be suppressed in production.",
        "before_you_apply": "Check application middleware settings to disable automatic framework attribution headers.",
        "caveat": "",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'x-powered-by'",
        "remediation": {
            "nginx": "proxy_hide_header X-Powered-By;",
            "apache": "Header unset X-Powered-By",
            "express": "app.disable('x-powered-by');",
        },
    },
    {
        "id": "CR-008",
        "name": "Referrer Policy Missing",
        "category": "Privacy and Browser Security",
        "high_level_category": "Privacy and Browser Security",
        "severity": "Low",
        "human_severity": "Fix when you can",
        "plain_why": "Without an explicit policy, the browser may send full URLs containing private parameters or path identifiers to external sites when following links.",
        "plain_fix": "Add the Referrer-Policy: strict-origin-when-cross-origin header to send only origin domains across sites.",
        "cwe": "CWE-200",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Without an explicit referrer policy, sensitive URLs containing IDs or tokens may leak to third-party domains.",
        "how_evaluated": "Checks for the Referrer-Policy header.",
        "context_note": "Referrer headers can leak query strings containing session IDs, search terms, or user identifiers to third-party endpoints.",
        "before_you_apply": "Confirm whether analytics or external affiliate links rely on specific URL query parameters in referrer headers.",
        "caveat": "",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'referrer-policy'",
        "remediation": {
            "nginx": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
            "apache": "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
            "express": "const helmet = require('helmet');\napp.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));",
        },
    },
    {
        "id": "CR-009",
        "name": "Permissions Policy Missing",
        "category": "Browser Security",
        "high_level_category": "Browser Security",
        "severity": "Info",
        "human_severity": "Good to know",
        "plain_why": "Without an explicit permissions policy, embedded third-party frames or features are not restricted from requesting access to device sensors, camera, or microphone.",
        "plain_fix": "Add the Permissions-Policy header explicitly restricting device APIs like camera, microphone, and geolocation.",
        "cwe": "CWE-693",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Permissions-Policy allows developers to selectively disable powerful browser APIs (camera, microphone, geolocation).",
        "how_evaluated": "Checks for the Permissions-Policy response header.",
        "context_note": "Permissions-Policy allows document authors to define an allowlist of origins that may access browser hardware features.",
        "before_you_apply": "Audit whether your web app uses geolocation, webcam, microphone, or payment APIs before disabling them.",
        "caveat": "",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'permissions-policy'",
        "remediation": {
            "nginx": "add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;",
            "apache": "Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=()\"",
            "express": "app.use((req, res, next) => {\n    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');\n    next();\n});",
        },
    },
    {
        "id": "CR-010",
        "name": "Unsafe Referrer Policy",
        "category": "Privacy and Browser Security",
        "high_level_category": "Privacy and Browser Security",
        "severity": "Low",
        "human_severity": "Fix when you can",
        "plain_why": "The configured policy allows full sensitive URL paths and parameters to be transmitted to external domains on cross-origin requests.",
        "plain_fix": "Replace unsafe-url with Referrer-Policy: strict-origin-when-cross-origin in server response headers.",
        "cwe": "CWE-200",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Policies like 'unsafe-url' leak complete URL query strings to external resources on every outbound request.",
        "how_evaluated": "Detects if Referrer-Policy is set to unsafe-url or no-referrer-when-downgrade.",
        "context_note": "Policies such as unsafe-url or no-referrer-when-downgrade leak internal URL structures and parameters across origin boundaries.",
        "before_you_apply": "Verify that replacing unsafe-url does not impact necessary cross-origin referral tracking.",
        "caveat": "",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'referrer-policy'",
        "remediation": {
            "nginx": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
            "apache": "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
            "express": "app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));",
        },
    },
    {
        "id": "CR-011",
        "name": "Potentially Weak CSP Directive",
        "category": "Browser Security",
        "high_level_category": "Browser Security",
        "severity": "Medium",
        "human_severity": "Fix soon",
        "plain_why": "Allowing unsafe-inline or unsafe-eval weakens the policy sandbox, allowing injected scripts or unsafe string evaluations to execute.",
        "plain_fix": "Remove 'unsafe-inline' and 'unsafe-eval' from script-src in CSP, replacing them with cryptographic nonces or hashes.",
        "cwe": "CWE-693",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Directives allowing 'unsafe-inline' or 'unsafe-eval' neutralize XSS protections offered by CSP.",
        "how_evaluated": "Scans CSP directives for unsafe-inline, unsafe-eval, or data: script sources.",
        "context_note": "Directives permitting unsafe-inline or unsafe-eval remove core protections against Cross-Site Scripting.",
        "before_you_apply": "Refactor inline scripts and remove eval() calls by replacing them with external scripts or nonces.",
        "caveat": "Removing 'unsafe-inline' without nonces will prevent inline <script> tags from executing.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'content-security-policy'",
        "remediation": {
            "nginx": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self';\" always;",
            "apache": "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self';\"",
            "express": "app.use(helmet.contentSecurityPolicy({ directives: { scriptSrc: [\"'self'\", (req, res) => `'nonce-${res.locals.cspNonce}'`] } }));",
        },
    },
    {
        "id": "CR-012",
        "name": "Wildcard CORS Policy Detected",
        "category": "Cross-Origin Security",
        "high_level_category": "Cross-Origin Security",
        "severity": "Low",
        "human_severity": "Fix when you can",
        "plain_why": "A wildcard origin header allows any external web application to read API responses, bypassing standard same-origin boundary protections.",
        "plain_fix": "Set Access-Control-Allow-Origin to your exact trusted domain instead of the wildcard '*' symbol.",
        "cwe": "CWE-942",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Access-Control-Allow-Origin: * allows any web origin to read responses if authentication headers or credentials overlap.",
        "how_evaluated": "Checks if Access-Control-Allow-Origin is set to wildcard '*' on sensitive response endpoints.",
        "context_note": "Access-Control-Allow-Origin: * allows untrusted cross-origin origins to read response bodies in browsers.",
        "before_you_apply": "Enumerate all legitimate client origins that require API access.",
        "caveat": "Restricting CORS will block unauthorized third-party frontends from consuming your API responses directly in browsers.",
        "verify_the_fix": "curl -sI -H 'Origin: https://evil.example' https://example.com | grep -i 'access-control-allow-origin'",
        "remediation": {
            "nginx": "add_header Access-Control-Allow-Origin \"https://app.example.com\" always;",
            "apache": "Header always set Access-Control-Allow-Origin \"https://app.example.com\"",
            "express": "const cors = require('cors');\napp.use(cors({ origin: 'https://app.example.com', credentials: true }));",
        },
    },
    {
        "id": "CR-013",
        "name": "Cross-Origin Opener Policy Missing",
        "category": "Cross-Origin Security",
        "high_level_category": "Cross-Origin Security",
        "severity": "Info",
        "human_severity": "Good to know",
        "plain_why": "Without COOP, cross-origin popups or opener tabs share a browsing context group, leaving the window vulnerable to memory and timing leaks.",
        "plain_fix": "Add the Cross-Origin-Opener-Policy: same-origin header to isolate your page in its own browsing process.",
        "cwe": "CWE-693",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "COOP ensures a top-level document does not share a browsing context group with cross-origin documents, mitigating Spectre-class attacks.",
        "how_evaluated": "Checks for Cross-Origin-Opener-Policy: same-origin.",
        "context_note": "COOP isolates top-level documents from cross-origin documents to protect process memory against speculative execution attacks.",
        "before_you_apply": "Check if your site utilizes OAuth popup logins, payment gateways, or web workers that require window.opener communication.",
        "caveat": "Test before enabling: this can break embeds, third-party scripts or CDN assets.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'cross-origin-opener-policy'",
        "remediation": {
            "nginx": "add_header Cross-Origin-Opener-Policy \"same-origin\" always;",
            "apache": "Header always set Cross-Origin-Opener-Policy \"same-origin\"",
            "express": "app.use(helmet.crossOriginOpenerPolicy({ policy: 'same-origin' }));",
        },
    },
    {
        "id": "CR-014",
        "name": "Cross-Origin Resource Policy Missing",
        "category": "Cross-Origin Security",
        "high_level_category": "Cross-Origin Security",
        "severity": "Info",
        "human_severity": "Good to know",
        "plain_why": "Without CORP, external sites can load your media, scripts, and resources directly without explicit origin permission.",
        "plain_fix": "Add the Cross-Origin-Resource-Policy: same-origin header to block other sites from loading your assets.",
        "cwe": "CWE-693",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "CORP controls which origins may load a resource, preventing cross-origin embedding and speculative side-channel attacks.",
        "how_evaluated": "Checks for Cross-Origin-Resource-Policy header.",
        "context_note": "CORP controls which origins may load a resource, preventing cross-origin embedding and speculative side-channel attacks.",
        "before_you_apply": "Verify whether external domains legitimately load images, fonts, or assets hosted on this origin.",
        "caveat": "Test before enabling: this can break embeds, third-party scripts or CDN assets.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'cross-origin-resource-policy'",
        "remediation": {
            "nginx": "add_header Cross-Origin-Resource-Policy \"same-origin\" always;",
            "apache": "Header always set Cross-Origin-Resource-Policy \"same-origin\"",
            "express": "app.use(helmet.crossOriginResourcePolicy({ policy: 'same-origin' }));",
        },
    },
    {
        "id": "CR-015",
        "name": "Cross-Origin Embedder Policy Missing",
        "category": "Cross-Origin Security",
        "high_level_category": "Cross-Origin Security",
        "severity": "Info",
        "human_severity": "Good to know",
        "plain_why": "Without COEP, the document can load cross-origin resources that have not explicitly opted into being embedded.",
        "plain_fix": "Add the Cross-Origin-Embedder-Policy: require-corp header to ensure external assets explicitly grant consent.",
        "cwe": "CWE-693",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "COEP prevents a document from loading cross-origin resources that do not explicitly grant permission.",
        "how_evaluated": "Checks for Cross-Origin-Embedder-Policy: require-corp.",
        "context_note": "COEP ensures a document cannot load cross-origin resources unless they explicitly opt in with CORP or CORS.",
        "before_you_apply": "Ensure all subresources (CDNs, fonts, analytics scripts, images) include CORP headers or CORS credentials.",
        "caveat": "Test before enabling: this can break embeds, third-party scripts or CDN assets.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'cross-origin-embedder-policy'",
        "remediation": {
            "nginx": "add_header Cross-Origin-Embedder-Policy \"require-corp\" always;",
            "apache": "Header always set Cross-Origin-Embedder-Policy \"require-corp\"",
            "express": "app.use(helmet.crossOriginEmbedderPolicy());",
        },
    },
    {
        "id": "CR-016",
        "name": "Cookie Missing Secure Flag",
        "category": "Session Security",
        "high_level_category": "Session Security",
        "severity": "Low",
        "human_severity": "Fix when you can",
        "plain_why": "Cookies without the Secure flag will be sent over unencrypted HTTP connections if the user ever visits via plain HTTP.",
        "plain_fix": "Set the Secure flag on all Set-Cookie headers so cookies are only transmitted over encrypted HTTPS.",
        "cwe": "CWE-614",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "Cookies without the Secure attribute are sent over unencrypted HTTP connections, exposing session cookies.",
        "how_evaluated": "Inspects Set-Cookie headers for '; Secure' attribute.",
        "context_note": "The Secure attribute instructs browsers to never send the cookie over unencrypted HTTP connections.",
        "before_you_apply": "Verify that your entire application is served exclusively over HTTPS so cookies can be transmitted.",
        "caveat": "Cookies marked Secure will be withheld by browsers if accessed over plain HTTP.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'set-cookie' | grep -i 'secure'",
        "remediation": {
            "nginx": "# Note: proxy_cookie_flags only affects proxied backend responses in Nginx reverse-proxy mode.\nproxy_cookie_flags ~ secure httponly samesite=lax;",
            "apache": "Header edit Set-Cookie ^(.*)$ \"$1; Secure\"",
            "express": "res.cookie('session_id', token, { secure: true, httpOnly: true, sameSite: 'lax' });",
        },
    },
    {
        "id": "CR-017",
        "name": "Cookie Missing HttpOnly Flag",
        "category": "Session Security",
        "high_level_category": "Session Security",
        "severity": "Low",
        "human_severity": "Fix when you can",
        "plain_why": "Cookies without HttpOnly can be accessed directly by client-side JavaScript, leaving session tokens exposed if a script injection occurs.",
        "plain_fix": "Set the HttpOnly flag on all Set-Cookie headers so client-side JavaScript cannot read the cookie.",
        "cwe": "CWE-1004",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "HttpOnly prevents client-side JavaScript from accessing cookies, mitigating session hijacking via XSS.",
        "how_evaluated": "Inspects Set-Cookie headers for '; HttpOnly' attribute.",
        "context_note": "HttpOnly prevents client-side scripts from reading document.cookie, mitigating cookie theft via XSS.",
        "before_you_apply": "Ensure client-side JavaScript does not legitimately need to read this cookie value.",
        "caveat": "Client-side scripts cannot read HttpOnly cookies; ensure your frontend does not rely on document.cookie for these values.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'set-cookie' | grep -i 'httponly'",
        "remediation": {
            "nginx": "# Note: proxy_cookie_flags only affects proxied backend responses in Nginx reverse-proxy mode.\nproxy_cookie_flags ~ secure httponly samesite=lax;",
            "apache": "Header edit Set-Cookie ^(.*)$ \"$1; HttpOnly\"",
            "express": "res.cookie('session_id', token, { httpOnly: true, secure: true, sameSite: 'lax' });",
        },
    },
    {
        "id": "CR-018",
        "name": "Cookie SameSite Attribute Missing",
        "category": "Session Security",
        "high_level_category": "Session Security",
        "severity": "Low",
        "human_severity": "Fix when you can",
        "plain_why": "Cookies without SameSite restrictions are sent on cross-site requests, leaving user sessions without default protection against cross-site request forgery.",
        "plain_fix": "Set SameSite=Lax (or SameSite=Strict) on all Set-Cookie headers to block unauthorized cross-site requests.",
        "cwe": "CWE-1275",
        "owasp": "OWASP A05:2021 Security Misconfiguration",
        "why_it_matters": "SameSite controls cookie inclusion on cross-site requests, providing defense against Cross-Site Request Forgery (CSRF).",
        "how_evaluated": "Inspects Set-Cookie headers for 'SameSite=Lax|Strict|None' attribute.",
        "context_note": "SameSite restricts whether cookies are sent along with third-party cross-site requests.",
        "before_you_apply": "Ensure external authentication redirects or OAuth callbacks function correctly with SameSite=Lax.",
        "caveat": "SameSite=Strict prevents cookie transmission on all cross-site link navigations.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'set-cookie' | grep -i 'samesite'",
        "remediation": {
            "nginx": "# Note: proxy_cookie_flags only affects proxied backend responses in Nginx reverse-proxy mode.\nproxy_cookie_flags ~ secure httponly samesite=lax;",
            "apache": "Header edit Set-Cookie ^(.*)$ \"$1; SameSite=Lax\"",
            "express": "res.cookie('session_id', token, { sameSite: 'lax', httpOnly: true, secure: true });",
        },
    },
]

CHECK_CANONICAL_EXTENSIONS: Dict[str, Dict[str, Any]] = {
    "CR-001": {
        "pass_label": "HTTPS Encryption Enabled",
        "component": "Transport Layer",
        "affected_component": "Transport Layer",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
        "before_you_apply": "Obtain a valid TLS certificate from Let's Encrypt or your certificate authority before updating server configuration.",
        "verify_the_fix": "curl -sI http://example.com | grep -i 'location: https://'",
        "caveat": "",
    },
    "CR-002": {
        "pass_label": "HSTS Policy Enforced",
        "component": "HTTP Security Headers",
        "affected_component": "HTTP Security Headers",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
        "context_note": "Some domains are protected by browser preload lists even without this header. CyberRecon does not check preload status.",
        "before_you_apply": "Verify that all subdomains support HTTPS before deploying includeSubDomains. Do not submit to HSTS preload lists until fully tested.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'strict-transport-security'",
        "caveat": "Once HSTS is enabled, browsers will strictly refuse connections if SSL certificates expire or fail validation.",
    },
    "CR-003": {
        "pass_label": "Content Security Policy Enforced",
        "component": "HTTP Security Headers",
        "affected_component": "HTTP Security Headers",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
        "before_you_apply": "Audit all third-party scripts, styles, and inline event handlers. Test your policy using Content-Security-Policy-Report-Only first.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'content-security-policy'",
        "caveat": "A strict CSP will block inline scripts and unauthorized third-party widgets unless nonces, hashes, or trusted domains are configured.",
    },
    "CR-004": {
        "pass_label": "Clickjacking Protection Enforced",
        "component": "Frame Embedding Policy",
        "affected_component": "Frame Embedding Policy",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
        "before_you_apply": "Check whether legitimate partners or internal services need to embed your application within an iframe.",
        "verify_the_fix": "curl -sI https://example.com | grep -Ei 'x-frame-options|frame-ancestors'",
        "caveat": "",
    },
    "CR-005": {
        "pass_label": "MIME-Type Sniffing Protection Active",
        "component": "HTTP Security Headers",
        "affected_component": "HTTP Security Headers",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
        "before_you_apply": "Ensure all static assets and user uploads are served with their correct Content-Type header.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'x-content-type-options: nosniff'",
        "caveat": "",
    },
    "CR-006": {
        "pass_label": "Server Software Banner Concealed",
        "component": "Server Response Header",
        "affected_component": "Server Response Header",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Server",
        "before_you_apply": "Verify that your reverse proxy or load balancer does not re-inject default server tokens.",
        "verify_the_fix": "curl -sI https://example.com | grep -i '^server:'",
        "caveat": "",
    },
    "CR-007": {
        "pass_label": "Technology Fingerprints Concealed",
        "component": "Application Response Header",
        "affected_component": "Application Response Header",
        "doc_url": "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework",
        "before_you_apply": "Check application middleware settings to disable automatic framework attribution headers.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'x-powered-by'",
        "caveat": "",
    },
    "CR-008": {
        "pass_label": "Referrer Policy Configured",
        "component": "HTTP Security Headers",
        "affected_component": "HTTP Security Headers",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
        "before_you_apply": "Confirm whether analytics or external affiliate links rely on specific URL query parameters in referrer headers.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'referrer-policy'",
        "caveat": "",
    },
    "CR-009": {
        "pass_label": "Permissions Policy Active",
        "component": "Browser Feature Policy",
        "affected_component": "Browser Feature Policy",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
        "before_you_apply": "Audit whether your web app uses geolocation, webcam, microphone, or payment APIs before disabling them.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'permissions-policy'",
        "caveat": "",
    },
    "CR-010": {
        "pass_label": "Safe Referrer Policy Enforced",
        "component": "HTTP Security Headers",
        "affected_component": "HTTP Security Headers",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
        "before_you_apply": "Verify that replacing unsafe-url does not impact necessary cross-origin referral tracking.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'referrer-policy'",
        "caveat": "",
    },
    "CR-011": {
        "pass_label": "Strict CSP Directives Enforced",
        "component": "Content Security Policy",
        "affected_component": "Content Security Policy",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
        "before_you_apply": "Refactor inline scripts and remove eval() calls by replacing them with external scripts or nonces.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'content-security-policy'",
        "caveat": "Removing 'unsafe-inline' without nonces will prevent inline <script> tags from executing.",
    },
    "CR-012": {
        "pass_label": "No cross-origin sharing enabled",
        "component": "CORS Configuration",
        "affected_component": "CORS Configuration",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
        "before_you_apply": "Enumerate all legitimate client origins that require API access.",
        "verify_the_fix": "curl -sI -H 'Origin: https://evil.example' https://example.com | grep -i 'access-control-allow-origin'",
        "caveat": "Restricting CORS will block unauthorized third-party frontends from consuming your API responses directly in browsers.",
    },
    "CR-013": {
        "pass_label": "Cross-Origin Opener Isolation Active",
        "component": "Cross-Origin Isolation",
        "affected_component": "Cross-Origin Isolation",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy",
        "before_you_apply": "Check if your site utilizes OAuth popup logins, payment gateways, or web workers that require window.opener communication.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'cross-origin-opener-policy'",
        "caveat": "Test before enabling: this can break embeds, third-party scripts or CDN assets.",
    },
    "CR-014": {
        "pass_label": "Cross-Origin Resource Policy Enforced",
        "component": "Cross-Origin Resource Policy",
        "affected_component": "Cross-Origin Resource Policy",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy",
        "before_you_apply": "Verify whether external domains legitimately load images, fonts, or assets hosted on this origin.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'cross-origin-resource-policy'",
        "caveat": "Test before enabling: this can break embeds, third-party scripts or CDN assets.",
    },
    "CR-015": {
        "pass_label": "Cross-Origin Embedder Isolation Active",
        "component": "Cross-Origin Isolation",
        "affected_component": "Cross-Origin Isolation",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy",
        "before_you_apply": "Ensure all subresources (CDNs, fonts, analytics scripts, images) include CORP headers or CORS credentials.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'cross-origin-embedder-policy'",
        "caveat": "Test before enabling: this can break embeds, third-party scripts or CDN assets.",
    },
    "CR-016": {
        "pass_label": "Secure Cookie Flags Enforced",
        "component": "Cookies",
        "affected_component": "Cookies",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#restrict_access_to_cookies",
        "before_you_apply": "Verify that your entire application is served exclusively over HTTPS so cookies can be transmitted.",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'set-cookie' | grep -i 'secure'",
        "caveat": "Cookies marked Secure will be withheld by browsers if accessed over plain HTTP.",
    },
    "CR-017": {
        "pass_label": "HttpOnly Cookie Flags Enforced",
        "component": "Cookies",
        "affected_component": "Cookies",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies#restrict_access_to_cookies",
        "before_you_apply": "Ensure client-side JavaScript does not legitimately need to read this cookie value (e.g. CSRF tokens read by JS frameworks).",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'set-cookie' | grep -i 'httponly'",
        "caveat": "Client-side scripts cannot read HttpOnly cookies; ensure your frontend does not rely on document.cookie for these values.",
    },
    "CR-018": {
        "pass_label": "SameSite Cookie Flags Enforced",
        "component": "Cookies",
        "affected_component": "Cookies",
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie/SameSite",
        "before_you_apply": "Determine whether the cookie is required for third-party embeds or cross-site redirections (e.g., SAML / OAuth callbacks).",
        "verify_the_fix": "curl -sI https://example.com | grep -i 'set-cookie' | grep -Ei 'samesite=(lax|strict)'",
        "caveat": "SameSite=Strict will withhold cookies when users click incoming links from external sites until they navigate internally.",
    },
}

STACK_DOCUMENTATION: Dict[str, str] = {
    "nginx": "https://nginx.org/en/docs/http/ngx_http_headers_module.html",
    "apache": "https://httpd.apache.org/docs/current/mod/mod_headers.html",
    "express": "https://helmetjs.github.io/",
    "nextjs": "https://nextjs.org/docs/app/api-reference/next-config-js/headers",
    "vercel": "https://vercel.com/docs/projects/project-configuration#headers",
    "netlify": "https://docs.netlify.com/routing/headers/",
    "cloudflare": "https://developers.cloudflare.com/pages/configuration/headers/",
}

for _chk in CHECK_REGISTRY:
    _ext = CHECK_CANONICAL_EXTENSIONS.get(_chk["id"], {})
    for _k, _v in _ext.items():
        _chk[_k] = _v

CHECK_BY_ID: Dict[str, Dict[str, Any]] = {
    check["id"]: check for check in CHECK_REGISTRY
}


# =========================================================
# POSTURE SCORE CALCULATION (DIMINISHING RETURNS)
# =========================================================

def get_penalty_for_index(severity: str, index: int) -> int:
    """Return diminishing penalty for the n-th finding of a given severity."""
    tiers = SEVERITY_TIERS.get(severity, [0])
    if index < len(tiers):
        return tiers[index]
    return tiers[-1]


def calculate_posture_score(
    findings: List[Dict[str, Any]],
    is_http: bool = False,
    is_lab: bool = False,
    version: str = SCORE_VERSION,
) -> Dict[str, Any]:
    """
    Compute real numerical score (0-100), letter grade (A-F),
    and category breakdown using diminishing returns and category caps.

    Local Lab Mode (is_lab=True):
    - When is_lab and is_http, the plain-HTTP cap (max 69 / Grade D) is NOT applied.
    - CR-001 and CR-002 are marked as N/A ('Local development over HTTP') and accrue 0 penalty.
    """
    severity_counts = {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Info": 0,
    }

    category_counts = {cat: 0 for cat in CANONICAL_CATEGORIES}
    category_penalties: Dict[str, int] = {cat: 0 for cat in CANONICAL_CATEGORIES}

    failed_check_ids = set()
    na_check_ids: List[str] = []

    # If unencrypted HTTP, evaluate NA status
    active_findings = []
    for f in findings:
        cid = f.get("finding_code") or (f.get("id") if isinstance(f.get("id"), str) and str(f.get("id")).startswith("CR-") else None) or f.get("check_id")
        if is_http and version != "v1.1-diminishing":
            if is_lab and cid in ("CR-001", "CR-002"):
                if cid not in na_check_ids:
                    na_check_ids.append(cid)
                continue
            elif not is_lab and cid == "CR-002":
                if "CR-002" not in na_check_ids:
                    na_check_ids.append("CR-002")
                continue
        active_findings.append(f)

    # Sort findings by severity priority: High, Medium, Low, Info
    sev_order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    sorted_findings = sorted(
        active_findings,
        key=lambda f: sev_order.get(f.get("severity", "Info"), 99)
    )

    for finding in sorted_findings:
        sev = finding.get("severity", "Info")
        if sev not in severity_counts:
            sev = "Info"
        
        idx = severity_counts[sev]
        severity_counts[sev] += 1
        penalty = get_penalty_for_index(sev, idx)

        cid = finding.get("finding_code") or (finding.get("id") if isinstance(finding.get("id"), str) and str(finding.get("id")).startswith("CR-") else None) or finding.get("check_id")
        if cid:
            failed_check_ids.add(cid)

        raw_cat = finding.get("category")
        if not raw_cat:
            reg_check = CHECK_BY_ID.get(cid, {})
            raw_cat = reg_check.get("category") or "Browser Security"
        cat = CATEGORY_MAPPING.get(raw_cat, raw_cat)
        if cat in category_counts:
            category_counts[cat] += 1
            category_penalties[cat] += penalty
        else:
            category_counts.setdefault(cat, 0)
            category_counts[cat] += 1
            category_penalties.setdefault(cat, 0)
            category_penalties[cat] += penalty

    # Apply category caps
    total_deduction = 0
    effective_category_penalties = {}
    for cat, pen in category_penalties.items():
        cap = CATEGORY_CAPS.get(cat, 35)
        effective = min(pen, cap)
        effective_category_penalties[cat] = effective
        total_deduction += effective

    score = max(0, min(100, 100 - total_deduction))

    # Determine letter grade
    grade = "F"
    label = "Critical Deficiencies"
    for threshold, g, lbl in GRADE_THRESHOLDS:
        if score >= threshold:
            grade = g
            label = lbl
            break

    # Unencrypted HTTP Handling & Capping (v1.2+)
    # In Local Lab mode, the plain-HTTP cap is NOT applied
    if is_http and version != "v1.1-diminishing":
        if is_lab:
            if "CR-001" not in na_check_ids:
                na_check_ids.append("CR-001")
            if "CR-002" not in na_check_ids:
                na_check_ids.append("CR-002")
            failed_check_ids.discard("CR-001")
            failed_check_ids.discard("CR-002")
        else:
            if "CR-002" not in na_check_ids:
                na_check_ids.append("CR-002")
            failed_check_ids.discard("CR-002")

            # Hard cap at Grade D (max score 69) for plain unencrypted HTTP on public targets
            if score > 69:
                score = 69
            if grade in ("A", "B", "C"):
                grade = "D"
                label = "Elevated Risk (Unencrypted HTTP)"

    passed_count = max(0, len(CHECK_REGISTRY) - len(na_check_ids) - len(failed_check_ids))

    return {
        "score": score,
        "grade": grade,
        "label": label,
        "score_version": version,
        "total_deduction": total_deduction,
        "severity_counts": severity_counts,
        "category_counts": category_counts,
        "category_penalties": effective_category_penalties,
        "total_checks": len(CHECK_REGISTRY),
        "passed_checks": passed_count,
        "failed_checks": len(failed_check_ids),
        "failed_check_ids": sorted(list(failed_check_ids)),
        "na_checks": len(na_check_ids),
        "na_check_ids": sorted(list(na_check_ids)),
        "is_unencrypted": is_http,
        "is_lab": is_lab,
    }


def get_check_registry() -> List[Dict[str, Any]]:
    """Return the 18 security checks catalog."""
    return CHECK_REGISTRY


def get_category_summary() -> Dict[str, int]:
    """
    Return counts strictly derived from the 18 checks registry across the 6 canonical categories:
    Transport Security: 2, Browser Security: 5, Privacy and Browser Security: 2,
    Cross-Origin Security: 4, Information Disclosure: 2, Session Security: 3.
    """
    counts: Dict[str, int] = {cat: 0 for cat in CANONICAL_CATEGORIES}
    for check in CHECK_REGISTRY:
        cat = check.get("category", "")
        if cat in counts:
            counts[cat] += 1
        else:
            counts[cat] = 1
    return counts


# Alias for compatibility
compute_posture_score = calculate_posture_score


def calculate_score_waterfall(
    findings: List[Dict[str, Any]],
    is_http: bool = False,
    is_lab: bool = False,
    version: str = SCORE_VERSION,
) -> List[Dict[str, Any]]:
    """
    Returns step-by-step mathematical score progression from 100 base score
    down through each deduction with category caps and HTTP unencrypted cap noted.
    """
    if not is_lab:
        failed_cr001 = any((f.get("finding_code") or (f.get("id") if isinstance(f.get("id"), str) and str(f.get("id")).startswith("CR-") else None) or f.get("check_id")) == "CR-001" for f in findings)
        if failed_cr001:
            is_http = True

    na_check_ids = []
    active_findings = []
    for f in findings:
        cid = f.get("finding_code") or (f.get("id") if isinstance(f.get("id"), str) and str(f.get("id")).startswith("CR-") else None) or f.get("check_id")
        if is_http and version != "v1.1-diminishing":
            if is_lab and cid in ("CR-001", "CR-002"):
                if cid not in na_check_ids:
                    na_check_ids.append(cid)
                continue
            elif not is_lab and cid == "CR-002":
                if "CR-002" not in na_check_ids:
                    na_check_ids.append("CR-002")
                continue
        active_findings.append(f)

    sev_order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    sorted_findings = sorted(
        active_findings,
        key=lambda f: sev_order.get(f.get("severity", "Info"), 99)
    )

    steps = [
        {
            "step": "base",
            "title": "Baseline Posture Score",
            "check_id": None,
            "severity": None,
            "human_severity": "Baseline",
            "deduction": 0,
            "running_score": 100,
            "note": "Initial baseline score prior to findings evaluation.",
        }
    ]

    running_score = 100
    severity_counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    category_penalties = {cat: 0 for cat in CANONICAL_CATEGORIES}

    for finding in sorted_findings:
        sev = finding.get("severity", "Info")
        if sev not in severity_counts:
            sev = "Info"
        idx = severity_counts[sev]
        severity_counts[sev] += 1
        penalty = get_penalty_for_index(sev, idx)

        cid = finding.get("finding_code") or (finding.get("id") if isinstance(finding.get("id"), str) and str(finding.get("id")).startswith("CR-") else None) or finding.get("check_id") or ""
        name = finding.get("name") or cid
        raw_cat = finding.get("category")
        if not raw_cat:
            reg_check = CHECK_BY_ID.get(cid, {})
            raw_cat = reg_check.get("category") or "Browser Security"
        cat = CATEGORY_MAPPING.get(raw_cat, raw_cat)
        category_penalties.setdefault(cat, 0)
        category_penalties[cat] += penalty

        running_score = max(0, running_score - penalty)
        steps.append({
            "step": "finding",
            "title": f"{cid}: {name}" if cid else name,
            "check_id": cid,
            "severity": sev,
            "human_severity": SEVERITY_HUMAN_LABELS.get(sev, sev),
            "category": cat,
            "deduction": penalty,
            "running_score": running_score,
            "note": f"{SEVERITY_HUMAN_LABELS.get(sev, sev)} penalty: -{penalty} pts",
        })

    # Apply category caps
    for cat, pen in category_penalties.items():
        cap = CATEGORY_CAPS.get(cat, 35)
        if pen > cap:
            overflow = pen - cap
            running_score = min(100, running_score + overflow)
            steps.append({
                "step": "cap",
                "title": f"Category Cap: {cat}",
                "check_id": None,
                "severity": None,
                "human_severity": "Cap Adjustment",
                "category": cat,
                "deduction": -overflow,
                "running_score": running_score,
                "note": f"Penalties in '{cat}' capped at maximum allowable -{cap} pts (+{overflow} pts restored).",
            })

    # Plain HTTP Unencrypted Cap (omitted in lab mode)
    if is_http and not is_lab and version != "v1.1-diminishing":
        if running_score > 69:
            http_cap_deduction = running_score - 69
            running_score = 69
            steps.append({
                "step": "http_cap",
                "title": f"Unencrypted HTTP cap: score limited to 69 (-{http_cap_deduction})",
                "check_id": "CR-001",
                "severity": "High",
                "human_severity": "Policy Cap",
                "category": "Transport Security",
                "deduction": http_cap_deduction,
                "running_score": 69,
                "note": "Unencrypted plain HTTP communication is capped at Grade D (max score 69).",
            })

    return steps

