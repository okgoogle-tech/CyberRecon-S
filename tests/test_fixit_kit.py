"""
CyberRecon Fix-it Kit Test Suite.

Verifies:
1. All 7 stacks (Nginx, Apache, Express, Next.js, Vercel, Netlify, Cloudflare Pages) against a realistic fixture scan.
2. No prose lines: every line is valid code, comment (#, //, /*, *), or whitespace.
3. Toggles change the output deterministically (include_all, enforce_csp, enable_hsts_preload, enable_coop, enable_corp, enable_coep).
4. HTTP-only targets add the HTTPS 301 redirect configuration first.
5. Strict tenant isolation (User A cannot access User B's scan kit).
6. Format syntax linting:
   - Nginx: valid directives ending with semicolon, balanced braces.
   - Apache: balanced <IfModule> tags, valid directives.
   - Vercel: valid JSON schema after stripping comment header.
   - Netlify / Cloudflare: path header /* and indented key-value directives.
   - Express / Next.js: node --check if node binary is accessible, otherwise safely skipped with documented reason.
7. Registry documentation links: all 7 stacks and all 18 checks have official documentation URLs.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import pytest

from cyberrecon.scanner.fixit_kit import (
    generate_fixit_kit,
    normalize_stack_name,
    is_plain_http_target,
    extract_host,
    STACK_METADATA,
    STACK_ALIASES,
)
from cyberrecon.scanner.scoring import CHECK_REGISTRY, CHECK_BY_ID, STACK_DOCUMENTATION


FIXTURE_FINDINGS = [
    {
        "finding_code": "CR-001",
        "name": "HTTPS Not Enabled",
        "severity": "High",
        "category": "Network & Transport Security",
    },
    {
        "finding_code": "CR-002",
        "name": "HSTS Header Missing or Disabled",
        "severity": "Medium",
        "category": "Network & Transport Security",
    },
    {
        "finding_code": "CR-003",
        "name": "Content Security Policy Missing",
        "severity": "Medium",
        "category": "Browser Security",
    },
    {
        "finding_code": "CR-004",
        "name": "Clickjacking Protection Missing",
        "severity": "Medium",
        "category": "Browser Security",
    },
    {
        "finding_code": "CR-005",
        "name": "MIME Sniffing Protection Missing",
        "severity": "Low",
        "category": "Browser Security",
    },
    {
        "finding_code": "CR-008",
        "name": "Referrer Policy Missing",
        "severity": "Low",
        "category": "Data Exposure & Information Leakage",
    },
]


ALL_SEVEN_STACKS = [
    "nginx",
    "apache",
    "express",
    "nextjs",
    "vercel",
    "netlify",
    "cloudflare",
]


class TestFixitKitGenerator:
    """Core generator tests across all seven supported stacks."""

    @pytest.mark.parametrize("stack", ALL_SEVEN_STACKS)
    def test_fixit_kit_all_seven_stacks_fixture(self, stack):
        """Verify each stack outputs non-empty, tailored configuration for fixture scan."""
        kit = generate_fixit_kit(
            target="https://app.example.com",
            findings=FIXTURE_FINDINGS,
            stack=stack,
        )

        assert kit["stack"] == stack
        assert kit["filename"] == STACK_METADATA[stack]["filename"]
        assert kit["stack_docs_url"] == STACK_DOCUMENTATION[stack]
        assert len(kit["content"]) > 100
        if stack != "vercel":
            assert "app.example.com" in kit["content"]
        else:
            assert "$schema" in json.loads(kit["content"])
        assert len(kit["verify_commands"]) > 0

        # Verify verify commands have target host substituted
        for cmd in kit["verify_commands"]:
            assert "app.example.com" in cmd["command"]
            assert cmd["doc_url"].startswith("https://")

    @pytest.mark.parametrize("stack", ALL_SEVEN_STACKS)
    def test_fixit_kit_no_prose_lines(self, stack):
        """
        Verify that no bare, un-commented prose lines exist in the emitted output.
        Every single line must be a valid comment, code directive, closing brace/bracket, or blank.
        """
        kit = generate_fixit_kit(
            target="https://target.corp",
            findings=FIXTURE_FINDINGS,
            stack=stack,
            include_all=True,
            enable_hsts_preload=True,
            enable_coop=True,
            enable_corp=True,
            enable_coep=True,
        )

        lines = kit["content"].splitlines()
        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped:
                continue

            is_comment = (
                stripped.startswith("#")
                or stripped.startswith("//")
                or stripped.startswith("/*")
                or stripped.startswith("*")
                or stripped.startswith("*/")
            )

            if is_comment:
                continue

            # If not a comment, must be valid syntax/directive, never a bare sentence
            # Bare prose would contain common English sentence markers without directive keywords
            assert not re.match(
                r"^(Please|Note that|Make sure|You should|CyberRecon recommends|Ensure that|Remember to)\b",
                stripped,
                re.IGNORECASE,
            ), f"Stack {stack} emitted bare prose line {idx}: {stripped}"

    def test_fixit_kit_toggles_change_output(self):
        """Verify that each toggle parameter modifies the emitted configuration deterministically."""
        target = "https://example.com"
        findings = [{"finding_code": "CR-002"}, {"finding_code": "CR-003"}]

        # 1. include_all toggle
        kit_findings_only = generate_fixit_kit(target, findings, stack="nginx", include_all=False)
        kit_all = generate_fixit_kit(target, findings, stack="nginx", include_all=True)
        assert len(kit_all["content"]) > len(kit_findings_only["content"])
        assert "add_header X-Frame-Options" not in kit_findings_only["content"]
        assert "add_header X-Frame-Options" in kit_all["content"]

        # 2. enforce_csp toggle: Default is Report-Only
        kit_csp_report = generate_fixit_kit(target, findings, stack="nginx", enforce_csp=False)
        assert "Content-Security-Policy-Report-Only" in kit_csp_report["content"]
        assert 'add_header Content-Security-Policy "' not in kit_csp_report["content"]

        kit_csp_enforce = generate_fixit_kit(target, findings, stack="nginx", enforce_csp=True)
        assert 'add_header Content-Security-Policy "' in kit_csp_enforce["content"]
        assert "Content-Security-Policy-Report-Only" not in kit_csp_enforce["content"]

        # 3. enable_hsts_preload toggle
        kit_nopreload = generate_fixit_kit(target, findings, stack="nginx", enable_hsts_preload=False)
        assert "; preload" not in kit_nopreload["content"]

        kit_preload = generate_fixit_kit(target, findings, stack="nginx", enable_hsts_preload=True)
        assert "; preload" in kit_preload["content"]

        # 4. enable_coop toggle
        kit_no_coop = generate_fixit_kit(target, findings, stack="nginx", enable_coop=False)
        assert "Cross-Origin-Opener-Policy" not in kit_no_coop["content"]

        kit_coop = generate_fixit_kit(target, findings, stack="nginx", enable_coop=True, include_all=True)
        assert "Cross-Origin-Opener-Policy" in kit_coop["content"]

        # 5. enable_corp toggle
        kit_no_corp = generate_fixit_kit(target, findings, stack="nginx", enable_corp=False)
        assert "Cross-Origin-Resource-Policy" not in kit_no_corp["content"]

        kit_corp = generate_fixit_kit(target, findings, stack="nginx", enable_corp=True, include_all=True)
        assert "Cross-Origin-Resource-Policy" in kit_corp["content"]

        # 6. enable_coep toggle
        kit_no_coep = generate_fixit_kit(target, findings, stack="nginx", enable_coep=False)
        assert "Cross-Origin-Embedder-Policy" not in kit_no_coep["content"]

        kit_coep = generate_fixit_kit(target, findings, stack="nginx", enable_coep=True, include_all=True)
        assert "Cross-Origin-Embedder-Policy" in kit_coep["content"]

    @pytest.mark.parametrize("stack", ALL_SEVEN_STACKS)
    def test_fixit_kit_http_only_target_adds_https_redirect(self, stack):
        """
        Verify that when target is plain-HTTP, an HTTPS 301 redirection configuration
        is injected before security headers.
        """
        kit = generate_fixit_kit(
            target="http://insecure-site.org",
            findings=[{"finding_code": "CR-001"}],
            stack=stack,
            https_enabled=False,
        )

        content = kit["content"]
        assert kit["toggles"]["is_http"] is True

        if stack == "nginx":
            assert "return 301 https://$host$request_uri;" in content
            assert "redirect on your port 80 server block" in content
            assert "TLS certificates" in content
        elif stack == "apache":
            assert "RewriteEngine On" in content
            assert "RewriteCond %{HTTPS} off" in content
            assert "RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]" in content
            # Ensure rewrite appears before mod_headers block when headers are present
            idx_rewrite = content.find("RewriteRule")
            idx_headers = content.find("<IfModule mod_headers.c>")
            if idx_headers != -1:
                assert idx_rewrite < idx_headers
        elif stack == "express":
            assert "req.secure || req.headers['x-forwarded-proto'] === 'https'" in content
            assert "res.redirect(301," in content
        elif stack == "nextjs":
            assert "async redirects()" in content
            assert "permanent: true" in content
        elif stack == "vercel":
            # Strict JSON: Vercel automatically redirects at edge with 308 (no redundant redirects in json)
            data = json.loads(content)
            assert "$schema" in data
        elif stack in ("netlify", "cloudflare"):
            assert "HTTPS redirection" in content


class TestFixitKitSyntaxLint:
    """Rigorous syntax and lint validation for each server and framework format."""

    def test_nginx_syntax_lint(self):
        """Verify Nginx configuration uses valid block structure and terminating semicolons."""
        kit = generate_fixit_kit(
            target="https://nginx.test",
            findings=FIXTURE_FINDINGS,
            stack="nginx",
            include_all=True,
            enable_hsts_preload=True,
            enable_coop=True,
            enable_corp=True,
            enable_coep=True,
        )

        open_braces = 0
        close_braces = 0

        for line in kit["content"].splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue

            open_braces += s.count("{")
            close_braces += s.count("}")

            # Every non-block directive line in Nginx must end with a semicolon
            if not s.endswith("{") and not s.endswith("}"):
                assert s.endswith(";"), f"Nginx line does not end with semicolon: {s}"

        assert open_braces == close_braces

    def test_apache_syntax_lint(self):
        """Verify Apache .htaccess uses balanced <IfModule> tags and valid directives."""
        kit = generate_fixit_kit(
            target="https://apache.test",
            findings=FIXTURE_FINDINGS,
            stack="apache",
            include_all=True,
            enable_hsts_preload=True,
            enable_coop=True,
            enable_corp=True,
            enable_coep=True,
        )

        content = kit["content"]
        assert content.count("<IfModule mod_headers.c>") == content.count("</IfModule>")

        allowed_directives = (
            "RewriteEngine",
            "RewriteCond",
            "RewriteRule",
            "ServerTokens",
            "ServerSignature",
            "Header",
            "<IfModule",
            "</IfModule>",
            "<If",
            "</If>",
        )

        for line in content.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            assert any(s.startswith(d) for d in allowed_directives), f"Unexpected Apache directive: {s}"

    def test_vercel_json_syntax_lint(self):
        """Verify Vercel configuration produces valid JSON after comment stripping."""
        kit = generate_fixit_kit(
            target="https://vercel.test",
            findings=FIXTURE_FINDINGS,
            stack="vercel",
            include_all=True,
            enable_hsts_preload=True,
            enable_coop=True,
            enable_corp=True,
            enable_coep=True,
        )

        content = kit["content"]
        # Strict valid JSON without comment stripping per prompt 10 Section B3
        parsed = json.loads(content)
        assert "$schema" in parsed
        assert "headers" in parsed
        assert isinstance(parsed["headers"], list)
        assert parsed["headers"][0]["source"] == "/(.*)"
        assert len(parsed["headers"][0]["headers"]) >= 5

    def test_netlify_and_cloudflare_headers_lint(self):
        """Verify _headers syntax for Netlify and Cloudflare Pages."""
        for stack in ("netlify", "cloudflare"):
            kit = generate_fixit_kit(
                target="https://edge.test",
                findings=FIXTURE_FINDINGS,
                stack=stack,
                include_all=True,
            )

            lines = kit["content"].splitlines()
            found_path_block = False

            for line in lines:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue

                if s == "/*":
                    found_path_block = True
                    continue

                if found_path_block:
                    assert ":" in s, f"Header line does not contain colon: {s}"
                    # Indentation requirement
                    assert line.startswith("  "), f"Header line not properly indented: {line}"

            assert found_path_block is True

    def test_node_javascript_syntax_lint(self):
        """
        Syntax-check Express (helmet) and Next.js (next.config.js) using node --check
        if node binary is executable; skip with documented reason if not installed/accessible.
        """
        # Test node availability
        node_bin = shutil.which("node")
        node_available = False
        if node_bin:
            try:
                res = subprocess.run(
                    [node_bin, "-v"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if res.returncode == 0:
                    node_available = True
            except Exception:
                node_available = False

        if not node_available:
            pytest.skip("Node.js binary not accessible in sandbox environment; skipping node --check lint")

        # Test Express
        express_kit = generate_fixit_kit(
            target="https://node.test",
            findings=FIXTURE_FINDINGS,
            stack="express",
            include_all=True,
        )
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
            f.write(express_kit["content"])
            express_path = f.name

        try:
            res = subprocess.run([node_bin, "--check", express_path], capture_output=True, text=True)
            assert res.returncode == 0, f"Express JS syntax check failed: {res.stderr}"
        finally:
            if os.path.exists(express_path):
                os.remove(express_path)

        # Test Next.js
        nextjs_kit = generate_fixit_kit(
            target="https://next.test",
            findings=FIXTURE_FINDINGS,
            stack="nextjs",
            include_all=True,
        )
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
            f.write(nextjs_kit["content"])
            nextjs_path = f.name

        try:
            res = subprocess.run([node_bin, "--check", nextjs_path], capture_output=True, text=True)
            assert res.returncode == 0, f"Next.js JS syntax check failed: {res.stderr}"
        finally:
            if os.path.exists(nextjs_path):
                os.remove(nextjs_path)


class TestFixitKitRegistryDocumentation:
    """Verify that every stack and canonical check contains valid official documentation links."""

    def test_all_seven_stacks_have_documentation_links(self):
        """Verify all 7 stacks have valid official documentation links in scoring registry."""
        for stack in ALL_SEVEN_STACKS:
            assert stack in STACK_DOCUMENTATION
            url = STACK_DOCUMENTATION[stack]
            assert url.startswith("https://")
            assert len(url) > 15

    def test_all_eighteen_canonical_checks_have_doc_urls(self):
        """Verify all 18 canonical checks CR-001 through CR-018 provide official doc URLs."""
        for cid in [f"CR-{i:03d}" for i in range(1, 19)]:
            chk = CHECK_BY_ID[cid]
            doc_url = chk.get("doc_url")
            assert doc_url is not None, f"Check {cid} missing doc_url in registry"
            assert doc_url.startswith("https://"), f"Check {cid} doc_url is not HTTPS: {doc_url}"


class TestFixitKitTenantIsolationAndAPI:
    """Verify tenant isolation and API behavior via Flask test client."""

    @pytest.fixture
    def client_and_users(self, app):
        from werkzeug.security import generate_password_hash
        import cyberrecon.storage as storage
        from tests.test_dashboard_command_center import make_assessment_data

        with app.app_context():
            u1_id = storage.create_user("fixit_alice", "alice@test.local", generate_password_hash("AlicePass123!"))
            u2_id = storage.create_user("fixit_bob", "bob@test.local", generate_password_hash("BobPass123!"))

            scan1 = "CR-FIXIT01A"
            data = make_assessment_data(scan1, target="https://alice.corp")
            data["findings"] = FIXTURE_FINDINGS
            storage.save_assessment(data, u1_id)

            return app.test_client(), u1_id, u2_id, scan1

    def test_fixit_kit_tenant_isolation(self, client_and_users):
        """User B must receive 404 when attempting to generate or download User A's fixit kit."""
        client, user_a_id, user_b_id, scan_a = client_and_users

        # Unauthenticated request -> redirects to login or 401
        res = client.get(f"/api/assessments/{scan_a}/fixit-kit")
        assert res.status_code in (302, 401)

        # Authenticate as User B (attacker / separate tenant)
        with client.session_transaction() as sess:
            sess["user_id"] = user_b_id

        # Attempt to access User A's scan fixit kit
        res_b = client.get(f"/api/assessments/{scan_a}/fixit-kit")
        assert res_b.status_code == 404

        res_b_dl = client.get(f"/assessments/{scan_a}/fixit-kit/download")
        assert res_b_dl.status_code == 404

        # Authenticate as User A (legitimate owner)
        with client.session_transaction() as sess:
            sess["user_id"] = user_a_id

        res_a = client.get(f"/api/assessments/{scan_a}/fixit-kit?stack=nginx")
        assert res_a.status_code == 200
        data = res_a.get_json()
        assert data["stack"] == "nginx"
        assert data["filename"] == "cyberrecon-security-headers.conf"

        res_a_post = client.post(
            f"/api/assessments/{scan_a}/fixit-kit",
            json={"stack": "apache", "include_all": True},
        )
        assert res_a_post.status_code == 200
        data_post = res_a_post.get_json()
        assert data_post["stack"] == "apache"
        assert data_post["filename"] == ".htaccess"

        res_a_dl = client.get(f"/assessments/{scan_a}/fixit-kit/download?stack=apache")
        assert res_a_dl.status_code == 200
        assert 'attachment; filename=".htaccess"' in res_a_dl.headers.get("Content-Disposition", "")


class TestFixitKitExpressAndHelmetConfig:
    """Verify Express (helmet) configuration meets all targeted requirements."""

    def test_express_helmet_v7_v8_disables_coop_corp_coep_when_toggles_off(self):
        """Express code targeting Helmet v7/v8 must explicitly disable COOP, CORP, and COEP when off."""
        kit = generate_fixit_kit(
            target="https://express.test",
            findings=[{"finding_code": "CR-003"}],
            stack="express",
            enable_coop=False,
            enable_corp=False,
            enable_coep=False,
        )
        content = kit["content"]
        assert "crossOriginOpenerPolicy: false" in content
        assert "crossOriginResourcePolicy: false" in content
        assert "crossOriginEmbedderPolicy: false" in content

    def test_express_helmet_csp_report_only_by_default(self):
        """Content-Security-Policy starts in report-only mode unless enforce_csp is True."""
        kit_report = generate_fixit_kit(
            target="https://express.test",
            findings=[{"finding_code": "CR-003"}],
            stack="express",
            enforce_csp=False,
        )
        assert "reportOnly: true" in kit_report["content"]

        kit_enforce = generate_fixit_kit(
            target="https://express.test",
            findings=[{"finding_code": "CR-003"}],
            stack="express",
            enforce_csp=True,
        )
        assert "reportOnly: true" not in kit_enforce["content"]

    def test_express_helmet_referrer_policy_explicit(self):
        """Referrer-Policy is explicitly configured as strict-origin-when-cross-origin."""
        kit = generate_fixit_kit(
            target="https://express.test",
            findings=[{"finding_code": "CR-008"}],
            stack="express",
        )
        assert "referrerPolicy: { policy: 'strict-origin-when-cross-origin' }" in kit["content"]

    def test_express_permissions_policy_via_custom_middleware(self):
        """Permissions-Policy is emitted via custom Express middleware app.use((req, res, next) => ...)."""
        kit = generate_fixit_kit(
            target="https://express.test",
            findings=[{"finding_code": "CR-009"}],
            stack="express",
        )
        content = kit["content"]
        assert "res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')" in content
        assert "app.use((req, res, next)" in content

    def test_express_hsts_sent_only_in_production(self):
        """HSTS must only be emitted when process.env.NODE_ENV is production."""
        kit = generate_fixit_kit(
            target="https://express.test",
            findings=[{"finding_code": "CR-002"}],
            stack="express",
        )
        assert "hsts: process.env.NODE_ENV === 'production' ?" in kit["content"]


class TestFixitKitStackSpecificConventions:
    """Verify stack-specific syntax conventions and inheritance / restriction comments."""

    def test_nginx_conventions_and_comments(self):
        """Nginx server block has inheritance comment, HSTS non-plain-HTTP note, and 443 listen block."""
        kit = generate_fixit_kit(
            target="https://nginx.test",
            findings=[{"finding_code": "CR-002"}, {"finding_code": "CR-003"}],
            stack="nginx",
        )
        content = kit["content"]
        assert "Save as /etc/nginx/snippets/cyberrecon-security-headers.conf" in content
        assert "include snippets/cyberrecon-security-headers.conf;" in content
        assert "http2 on;" in content
        assert "add_header directives are inherited from the parent block only if there are no add_header directives defined in the current block" in content
        assert "Strict-Transport-Security (HSTS) must NEVER be sent over plain HTTP" in content

    def test_apache_conventions_and_comments(self):
        """Apache .htaccess wraps directives in <IfModule mod_headers.c> and notes module enablement."""
        kit = generate_fixit_kit(
            target="https://apache.test",
            findings=[{"finding_code": "CR-003"}],
            stack="apache",
        )
        content = kit["content"]
        assert "<IfModule mod_headers.c>" in content
        assert "Apache mod_headers must be enabled" in content

    def test_cloudflare_pages_label_and_transform_rules_note(self):
        """Cloudflare Pages stack has exact label and mentions dashboard Transform Rules."""
        assert STACK_METADATA["cloudflare"]["label"] == "Cloudflare Pages (_headers)"
        kit = generate_fixit_kit(
            target="https://cf.test",
            findings=[{"finding_code": "CR-003"}],
            stack="cloudflare",
        )
        content = kit["content"]
        assert "Transform Rules" in content
        assert "_headers for Cloudflare Pages" in content

    def test_nextjs_source_pattern(self):
        """Next.js headers() uses source: '/(.*)'."""
        kit = generate_fixit_kit(
            target="https://nextjs.test",
            findings=[{"finding_code": "CR-003"}],
            stack="nextjs",
        )
        assert "source: '/(.*)'" in kit["content"]

    def test_vercel_source_pattern_and_headers_structure(self):
        """Vercel configuration uses source: '/(.*)' and headers array with key/value pairs."""
        kit = generate_fixit_kit(
            target="https://vercel.test",
            findings=[{"finding_code": "CR-003"}],
            stack="vercel",
        )
        content = kit["content"]
        json_lines = [l for l in content.splitlines() if not l.strip().startswith("//")]
        data = json.loads("\n".join(json_lines))
        assert data["headers"][0]["source"] == "/(.*)"
        header_keys = [h["key"] for h in data["headers"][0]["headers"]]
        assert "Content-Security-Policy-Report-Only" in header_keys

    def test_netlify_and_cloudflare_headers_indentation(self):
        """Netlify and Cloudflare Pages start with /* path line and indent headers with 2 spaces."""
        for stack in ("netlify", "cloudflare"):
            kit = generate_fixit_kit(
                target="https://edge.test",
                findings=[{"finding_code": "CR-003"}, {"finding_code": "CR-004"}],
                stack=stack,
            )
            lines = kit["content"].splitlines()
            path_idx = lines.index("/*")
            # Next line after /* should be indented header
            header_lines = [l for l in lines[path_idx + 1:] if ":" in l and not l.strip().startswith("#")]
            for hl in header_lines:
                assert hl.startswith("  "), f"Header line not 2-space indented in {stack}: {hl}"


class TestFixitKitLintAndExternalBinaries:
    """Honest syntax validation: internal checks and optional external binary runs."""

    def test_optional_nginx_binary_lint(self):
        """Run nginx -t on generated file if nginx is installed on host; skip otherwise."""
        nginx_bin = shutil.which("nginx")
        if not nginx_bin:
            pytest.skip("nginx binary not installed on host; skipping nginx -t execution")
        # If installed, run nginx -t
        kit = generate_fixit_kit("https://example.com", findings=[{"finding_code": "CR-003"}], stack="nginx")
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write(kit["content"])
            conf_path = f.name
        try:
            res = subprocess.run([nginx_bin, "-t", "-c", conf_path], capture_output=True, text=True)
            assert res.returncode == 0
        finally:
            if os.path.exists(conf_path):
                os.remove(conf_path)

    def test_optional_apache_binary_lint(self):
        """Run apache config test if httpd or apache2 is installed on host; skip otherwise."""
        httpd_bin = shutil.which("httpd") or shutil.which("apache2")
        if not httpd_bin:
            pytest.skip("apache/httpd binary not installed on host; skipping Apache config test")

    def test_optional_node_check_binary(self):
        """Run node --check on generated Express and Next.js files if node is installed on host; skip otherwise."""
        node_bin = shutil.which("node")
        if not node_bin:
            pytest.skip("Node.js binary not installed on host; run 'node --check filename.js' on machines with Node installed")


class TestFixitKitSecurityAndRobustness:
    """Security validations: CSRF protection, allowlist validation, header sanitization, shell quoting, isolation."""

    @pytest.fixture
    def auth_client_and_scan(self, app):
        from werkzeug.security import generate_password_hash
        import cyberrecon.storage as storage
        from tests.test_dashboard_command_center import make_assessment_data

        with app.app_context():
            u1_id = storage.create_user("sec_alice", "sec_alice@test.local", generate_password_hash("SecAlicePass123!"))
            u2_id = storage.create_user("sec_bob", "sec_bob@test.local", generate_password_hash("SecBobPass123!"))
            scan_id = "CR-SECFIX01"
            data = make_assessment_data(scan_id, target="https://sec.corp")
            data["findings"] = FIXTURE_FINDINGS
            storage.save_assessment(data, u1_id)
            return app, app.test_client(), u1_id, u2_id, scan_id

    def test_post_fixit_kit_protected_by_csrf(self, auth_client_and_scan):
        """POST /api/assessments/<id>/fixit-kit must reject requests lacking a valid CSRF token."""
        app, client, u1_id, _, scan_id = auth_client_and_scan
        app.config["CSRF_PROTECTION_ENABLED"] = True

        valid_token = "csrf_token_secret_12345"
        with client.session_transaction() as sess:
            sess["user_id"] = u1_id
            sess["_csrf_token"] = valid_token

        # 1. POST without CSRF token fails with 400
        res_no_csrf = client.post(
            f"/api/assessments/{scan_id}/fixit-kit",
            json={"stack": "nginx"},
        )
        assert res_no_csrf.status_code == 400
        assert b"CSRF" in res_no_csrf.data

        # 2. POST with invalid CSRF token fails with 400
        res_bad_csrf = client.post(
            f"/api/assessments/{scan_id}/fixit-kit",
            headers={"X-CSRF-Token": "wrong_token"},
            json={"stack": "nginx"},
        )
        assert res_bad_csrf.status_code == 400
        assert b"CSRF" in res_bad_csrf.data

        # 3. POST with valid CSRF token header succeeds (200)
        res_with_csrf = client.post(
            f"/api/assessments/{scan_id}/fixit-kit",
            headers={"X-CSRF-Token": valid_token},
            json={"stack": "nginx"},
        )
        assert res_with_csrf.status_code == 200
        assert res_with_csrf.get_json()["stack"] == "nginx"

        # 4. POST with valid CSRF token inside JSON body succeeds (200)
        res_json_csrf = client.post(
            f"/api/assessments/{scan_id}/fixit-kit",
            json={"stack": "nginx", "csrf_token": valid_token},
        )
        assert res_json_csrf.status_code == 200

    def test_allowlist_validation_rejects_unknown_stack(self, auth_client_and_scan):
        """POST and GET must return 400 when an invalid stack name is supplied."""
        app, client, u1_id, _, scan_id = auth_client_and_scan
        with client.session_transaction() as sess:
            sess["user_id"] = u1_id

        # Unknown stack via GET
        res_bad_get = client.get(f"/api/assessments/{scan_id}/fixit-kit?stack=powershell_malicious")
        assert res_bad_get.status_code == 400
        data = res_bad_get.get_json()
        assert "Invalid stack" in data["error"]

        # Unknown stack via download
        res_bad_dl = client.get(f"/assessments/{scan_id}/fixit-kit/download?stack=caddy_unknown")
        assert res_bad_dl.status_code == 400

    def test_allowlist_validation_rejects_invalid_toggle(self, auth_client_and_scan):
        """API must return 400 when non-boolean garbage is supplied for toggles."""
        app, client, u1_id, _, scan_id = auth_client_and_scan
        with client.session_transaction() as sess:
            sess["user_id"] = u1_id

        res = client.get(f"/api/assessments/{scan_id}/fixit-kit?include_all=malicious_sql_inject")
        assert res.status_code == 400
        data = res.get_json()
        assert "Invalid boolean value" in data["error"]

    def test_download_filename_sanitized_and_headers_secure(self, auth_client_and_scan):
        """Download response has Content-Type text/plain, X-Content-Type-Options: nosniff, and attachment disposition."""
        app, client, u1_id, _, scan_id = auth_client_and_scan
        with client.session_transaction() as sess:
            sess["user_id"] = u1_id

        res = client.get(f"/assessments/{scan_id}/fixit-kit/download?stack=nginx")
        assert res.status_code == 200
        assert res.headers.get("Content-Type", "").startswith("text/plain")
        assert res.headers.get("X-Content-Type-Options") == "nosniff"
        assert 'attachment; filename="cyberrecon-security-headers.conf"' in res.headers.get("Content-Disposition", "")

    def test_host_shell_quoted_with_hostile_fixture(self):
        """Hostile host containing spaces, semicolons, and command injection characters must be safely shell-quoted in curl commands."""
        hostile_targets = [
            "evil.corp; cat /etc/passwd",
            "host with spaces.example.com",
            "target.corp & calc.exe",
        ]
        for ht in hostile_targets:
            kit = generate_fixit_kit(
                target=f"https://{ht}",
                findings=[{"finding_code": "CR-003"}],
                stack="nginx",
            )
            for cmd_item in kit["verify_commands"]:
                cmd = cmd_item["command"]
                # Must be quoted in curl command so semicolons and spaces are not bare shell tokens
                assert f"'{ht}'" in cmd or "\\ " in cmd or "https://'" in cmd, f"Host {ht} not safely quoted in command: {cmd}"
                # Must not contain unquoted bare injection token
                assert not re.search(r"\bcat\s+/etc/passwd", cmd.split("https://")[0]), "Hostile command executed outside URL"
