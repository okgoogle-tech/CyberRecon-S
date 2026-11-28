

import hmac
import os
import re
import secrets
import sqlite3

from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from urllib.parse import urlsplit

from flask import (
    Flask,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from werkzeug.security import (
    check_password_hash,
    generate_password_hash,
)

from cyberrecon.scanner.assessment import run_assessment
from cyberrecon.scanner.comparison import compare_assessments
from cyberrecon.scanner.security_analysis import SECURITY_CHECK_COUNT
from cyberrecon.scanner.export import (
    sanitize_export_filename,
    generate_csv_report,
    generate_pdf_report,
    enrich_finding,
    sort_findings_fix_first,
)
from cyberrecon.scanner.report_model import (
    build_report_model,
    format_scan_timestamp,
)
from cyberrecon.scanner.fixit_kit import (
    generate_fixit_kit,
    normalize_stack_name,
    STACK_METADATA,
    STACK_ALIASES,
)
from cyberrecon.scanner.scoring import (
    CHECK_REGISTRY,
    CANONICAL_CATEGORIES,
    CATEGORY_CAPS,
    GRADE_THRESHOLDS,
    SCORE_VERSION,
    SEVERITY_TIERS,
    SEVERITY_HUMAN_LABELS,
    calculate_posture_score,
    calculate_score_waterfall,
    get_category_summary,
)

from concurrent.futures import ThreadPoolExecutor

from cyberrecon.storage import (
    create_user,
    get_completed_scans,
    get_dashboard_analytics,
    get_scan_by_id,
    get_scan_history,
    get_user_by_email,
    get_user_by_username,
    get_user_by_id,
    initialize_database,
    save_assessment,
    delete_assessment_by_id,
    bulk_delete_assessments,
    update_user_password,
    export_user_data,
    delete_user_account,
    get_user_targets_summary,
    create_pending_scan,
    save_scan_event,
    get_scan_events,
    count_active_scans_for_user,
    cancel_scan,
    mark_scan_failed,
    get_previous_target_scan,
)

# Global bounded background thread pool for live scans
# Documentation: Gunicorn deployments should specify --threads 4 or higher (e.g. gunicorn -w 2 --threads 4 wsgi:app)
# to ensure concurrent worker capacity for background telemetry and polling.
scan_thread_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="cyberrecon_scan")


# =========================================================
# APPLICATION SECURITY HELPERS
# =========================================================


def get_secret_key():
    """
    Return a stable Flask session secret.

    Production:
        CYBERRECON_SECRET_KEY=<strong random secret>

    Development:
        data/.session_secret
    """

    environment_key = os.environ.get(
        "CYBERRECON_SECRET_KEY"
    )

    if environment_key:
        return environment_key

    project_root = (
        Path(__file__).resolve().parents[2]
    )

    secret_file = (
        project_root
        / "data"
        / ".session_secret"
    )

    secret_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    if secret_file.exists():
        stored_key = secret_file.read_text(
            encoding="utf-8"
        ).strip()

        if stored_key:
            try:
                secret_file.chmod(0o600)
            except OSError:
                pass

            return stored_key

    secret_key = secrets.token_hex(32)

    secret_file.write_text(
        secret_key,
        encoding="utf-8",
    )

    try:
        secret_file.chmod(0o600)
    except OSError:
        pass

    return secret_key


def login_required(view_function):
    """
    Require an authenticated CyberRecon session.
    Returns 401 JSON for /api/ endpoints and redirects to login for HTML pages.
    """

    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        if session.get("user_id") is None:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized. Please authenticate.", "status": 401}), 401

            return redirect(
                url_for(
                    "login",
                    next=request.path,
                )
            )

        return view_function(
            *args,
            **kwargs,
        )

    return wrapped_view


def is_safe_local_redirect(target):
    """
    Permit only local application redirects.
    Prevents open redirects via external URLs, protocol-relative URLs (//evil.com),
    javascript: URIs, backslashes (/\\evil.com), or control characters.
    """
    if not target or not isinstance(target, str):
        return False

    # Disallow control characters or whitespace
    if any(c in target for c in ['\r', '\n', '\t', '\0', ' ']):
        return False

    # Prevent backslash bypass (e.g. /\evil.com, /\\evil.com)
    if '\\' in target:
        return False

    # Prevent protocol-relative URLs (e.g. //evil.com)
    if target.startswith('//'):
        return False

    # Must strictly start with a single leading slash
    if not target.startswith('/'):
        return False

    try:
        parsed = urlsplit(target)
    except Exception:
        return False

    # Must have no scheme (e.g. http:, https:, javascript:, data:)
    if parsed.scheme:
        return False

    # Must have no network location / host
    if parsed.netloc:
        return False

    return True


# =========================================================
# CSRF PROTECTION
# =========================================================


def generate_csrf_token():
    """
    Return the CSRF token stored in the current session.

    A cryptographically random token is generated if
    the session does not already contain one.
    """

    token = session.get("_csrf_token")

    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token

    return token


def validate_csrf_token(submitted_token):
    """
    Compare the submitted CSRF token with the token
    stored in the user's session.
    """

    stored_token = session.get(
        "_csrf_token"
    )

    if not stored_token:
        return False

    if not submitted_token:
        return False

    if not isinstance(
        submitted_token,
        str,
    ):
        return False

    try:
        return hmac.compare_digest(
            stored_token,
            submitted_token,
        )

    except TypeError:
        return False


def get_build_stamp():
    """
    Compute a deterministic short build stamp based on static and template directory mtimes.
    Guarantees absolute version visibility and cache-busting.
    """
    import hashlib
    hasher = hashlib.sha256()
    root = Path(__file__).resolve().parent
    for sub in ("templates", "static"):
        p = root / sub
        if p.exists():
            for f in sorted(p.rglob("*")):
                if f.is_file():
                    try:
                        hasher.update(str(f.stat().st_mtime_ns).encode("utf-8"))
                    except OSError:
                        pass
    return hasher.hexdigest()[:8]


# =========================================================
# APPLICATION FACTORY
# =========================================================


def create_app(test_config=None):

    app = Flask(__name__)

    # Flask sessions use cryptographically signed client-side cookies (HMAC with SECRET_KEY).
    # They are tamper-evident and protected against unauthorized modification, but not encrypted.
    app.config.update(
        SECRET_KEY=get_secret_key(),

        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",

        SESSION_COOKIE_SECURE=(
            os.environ.get(
                "CYBERRECON_SECURE_COOKIES",
                "0",
            )
            == "1"
        ),

        PERMANENT_SESSION_LIFETIME=timedelta(
            hours=8
        ),

        MAX_CONTENT_LENGTH=64 * 1024,

        # Development environment zero-caching and hot reload
        TEMPLATES_AUTO_RELOAD=True,
        SEND_FILE_MAX_AGE_DEFAULT=0,

        # Enabled by default in the real application.
        CSRF_PROTECTION_ENABLED=True,
    )

    if test_config:
        app.config.update(
            test_config
        )

    initialize_database()


    # =====================================================
    # CSRF VALIDATION
    # =====================================================

    @app.before_request
    def protect_post_requests():
        """
        Validate all POST requests.

        This automatically protects present and future
        CyberRecon POST routes unless explicitly disabled
        in the test configuration.
        """

        if not app.config.get(
            "CSRF_PROTECTION_ENABLED",
            True,
        ):
            return None

        if request.method != "POST":
            return None

        submitted_token = (
            request.form.get(
                "csrf_token"
            )
            or request.headers.get(
                "X-CSRF-Token"
            )
        )
        if not submitted_token and request.is_json:
            json_body = request.get_json(silent=True)
            if isinstance(json_body, dict):
                submitted_token = json_body.get("csrf_token")

        if not validate_csrf_token(
            submitted_token
        ):
            return (
                "Invalid or missing CSRF token.",
                400,
            )

        return None


    # =====================================================
    # SECURITY RESPONSE HEADERS
    # =====================================================

    @app.after_request
    def apply_security_headers(response):

        response.headers[
            "X-Content-Type-Options"
        ] = "nosniff"

        response.headers[
            "X-Frame-Options"
        ] = "DENY"

        response.headers[
            "Referrer-Policy"
        ] = (
            "strict-origin-when-cross-origin"
        )

        response.headers[
            "Permissions-Policy"
        ] = (
            "camera=(), "
            "microphone=(), "
            "geolocation=()"
        )

        response.headers[
            "Content-Security-Policy"
        ] = (
            "default-src 'self'; "
            "base-uri 'self'; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'"
        )

        if request.endpoint != "static":

            response.headers[
                "Cache-Control"
            ] = (
                "no-store, "
                "no-cache, "
                "must-revalidate, "
                "max-age=0"
            )

            response.headers[
                "Pragma"
            ] = "no-cache"

        if (
            request.is_secure
            and os.environ.get(
                "CYBERRECON_ENABLE_HSTS",
                "0",
            )
            == "1"
        ):

            response.headers[
                "Strict-Transport-Security"
            ] = (
                "max-age=31536000; "
                "includeSubDomains"
            )

        return response


    # =====================================================
    # ERROR HANDLERS
    # =====================================================

    @app.errorhandler(404)
    def not_found(error):

        return (
            "CyberRecon resource not found.",
            404,
        )


    @app.errorhandler(413)
    def request_too_large(error):

        return (
            "Request exceeds CyberRecon's "
            "allowed size limit.",
            413,
        )


    @app.errorhandler(500)
    def internal_error(error):
        return (
            "CyberRecon encountered an "
            "internal application error.",
            500,
        )


    # =====================================================
    # TEMPLATE CONTEXT & FILTERS
    # =====================================================

    @app.template_filter("host_only")
    def host_only_filter(val):
        if not val or val == "all":
            return str(val)
        s = str(val).strip()
        if s.startswith("https://"):
            s = s[8:]
        elif s.startswith("http://"):
            s = s[7:]
        s = s.rstrip("/")
        if "/" in s:
            s = s.split("/")[0]
        return s

    @app.template_filter("thousands")
    def thousands_filter(val):
        try:
            return f"{int(val):,}"
        except (ValueError, TypeError):
            return val

    @app.template_filter("time_ago")
    def time_ago_filter(dt_val):
        if not dt_val:
            return "Never"
        now = datetime.now(timezone.utc)
        dt = None
        if isinstance(dt_val, str):
            for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
                try:
                    dt = datetime.strptime(dt_val.replace("+00:00", "Z"), fmt)
                    if not dt.tzinfo:
                        dt = dt.replace(tzinfo=timezone.utc)
                    break
                except ValueError:
                    continue
        elif isinstance(dt_val, (int, float)):
            dt = datetime.fromtimestamp(dt_val, tz=timezone.utc)
        elif isinstance(dt_val, datetime):
            dt = dt_val if dt_val.tzinfo else dt_val.replace(tzinfo=timezone.utc)

        if not dt:
            return str(dt_val)

        delta = now - dt
        seconds = max(0, int(delta.total_seconds()))
        if seconds < 60:
            return "just now"
        elif seconds < 3600:
            m = seconds // 60
            return f"{m} minute{'s' if m != 1 else ''} ago"
        elif seconds < 86400:
            h = seconds // 3600
            return f"{h} hour{'s' if h != 1 else ''} ago"
        elif seconds < 172800:
            return "yesterday"
        elif seconds < 2592000:
            d = seconds // 86400
            return f"{d} days ago"
        else:
            return dt.strftime("%b %d, %Y")

    @app.template_filter("human_severity")
    def human_severity_filter(sev):
        labels = {
            "High": "Fix now",
            "Medium": "Fix soon",
            "Low": "Fix when you can",
            "Info": "Good to know",
            "Informational": "Good to know",
            "Pass": "Passed",
        }
        return labels.get(str(sev).title(), "Fix soon")

    @app.template_filter("scan_timestamp")
    def scan_timestamp_filter(ts_val):
        if not ts_val:
            return ""
        try:
            return format_scan_timestamp(ts_val)
        except Exception:
            return str(ts_val)

    @app.context_processor
    def inject_global_template_values():
        current_stamp = get_build_stamp()

        def versioned_static(filename):
            return url_for("static", filename=filename, v=current_stamp)

        return {
            "current_user_id":
                session.get("user_id"),

            "current_username":
                session.get("username"),

            "csrf_token":
                generate_csrf_token(),

            "versioned_static":
                versioned_static,

            "build_stamp":
                current_stamp,

            "asset_version":
                "2.5.0",

            "SEVERITY_HUMAN_LABELS":
                SEVERITY_HUMAN_LABELS,
        }

    # =====================================================
    # HEALTH CHECK & BUILD VISIBILITY
    # =====================================================

    @app.route("/healthz")
    def healthz():
        """Unauthenticated health & build verification endpoint."""
        from cyberrecon.scanner.target import get_lab_mode_config
        is_prod = (
            os.environ.get("CYBERRECON_ENV") == "production"
            or os.environ.get("FLASK_ENV") == "production"
            or app.config.get("ENV") == "production"
        )
        if is_prod:
            return jsonify({"status": "ok"})

        stamp = get_build_stamp()
        lab_cfg = get_lab_mode_config()
        return jsonify({
            "status": "ok",
            "build_stamp": stamp,
            "version": "1.2",
            "lab_mode": lab_cfg["enabled"],
        })


    # =====================================================
    # HOME
    # =====================================================

    @app.route("/")
    def home():
        # Compute landing product shot sample score consistently from scoring engine
        sample_findings = [
            {"id": "CR-002", "name": "HSTS Header Missing or Disabled", "severity": "Medium", "category": "Transport Security"}
        ]
        sample_posture = calculate_posture_score(sample_findings)

        return render_template(
            "index.html",
            check_count=len(CHECK_REGISTRY),
            category_counts=get_category_summary(),
            sample_posture=sample_posture,
        )


    # =====================================================
    # ABOUT (Methodology, 18 Checks, Scoring, SSRF, FAQ)
    # =====================================================

    @app.route("/about")
    def about():

        return render_template(
            "about.html",
            checks=CHECK_REGISTRY,
            category_counts=get_category_summary(),
            score_version=SCORE_VERSION,
            category_caps=CATEGORY_CAPS,
            severity_tiers=SEVERITY_TIERS,
            grade_thresholds=GRADE_THRESHOLDS,
        )


    # =====================================================
    # PRIVACY POLICY & TERMS OF RESPONSIBLE USE
    # =====================================================

    @app.route("/privacy")
    def privacy():

        return render_template(
            "privacy.html"
        )


    @app.route("/terms")
    def terms():

        return render_template(
            "terms.html"
        )


    # =====================================================
    # NEW ASSESSMENT WORKSPACE
    # =====================================================

    @app.route("/new")
    @login_required
    def new_assessment():

        user_id = session.get("user_id")
        target = request.args.get("target", "").strip()
        action = request.args.get("action", "").strip()

        recent_targets = []
        if user_id:
            try:
                scans = get_scan_history(user_id)
                seen = set()
                for s in scans:
                    t = s.get("target", "").strip()
                    if t and t not in seen:
                        seen.add(t)
                        recent_targets.append(t)
                        if len(recent_targets) >= 4:
                            break
                if action == "reassess_latest" and not target and recent_targets:
                    target = recent_targets[0]
            except Exception:
                pass

        from cyberrecon.scanner.target import get_lab_mode_config
        from cyberrecon.scanner.practice_lab import get_practice_lab_challenge
        lab_cfg = get_lab_mode_config()
        lab_challenge = None
        if lab_cfg["enabled"] and user_id:
            try:
                lab_challenge = get_practice_lab_challenge(user_id)
            except Exception:
                lab_challenge = None

        return render_template(
            "new_assessment.html",
            target=target,
            recent_targets=recent_targets,
            check_count=SECURITY_CHECK_COUNT,
            error=None,
            lab_mode=lab_cfg["enabled"],
            lab_allowlist=lab_cfg["allowlist"],
            lab_allowlist_summary=", ".join(lab_cfg["allowlist"]) if lab_cfg["allowlist"] else "loopback (127.0.0.1, localhost, ::1)",
            lab_challenge=lab_challenge,
        )


    # =====================================================
    # REGISTER
    # =====================================================

    @app.route(
        "/register",
        methods=[
            "GET",
            "POST",
        ],
    )
    def register():

        if session.get("user_id"):
            return redirect(
                url_for("dashboard")
            )

        error = None
        success = None

        if request.method == "POST":

            username = (
                request.form.get(
                    "username",
                    "",
                ).strip()
            )

            email = (
                request.form.get(
                    "email",
                    "",
                )
                .strip()
                .lower()
            )

            password = request.form.get(
                "password",
                "",
            )

            confirm_password = (
                request.form.get(
                    "confirm_password",
                    "",
                )
            )

            if not username:

                error = (
                    "Username is required."
                )

            elif not re.fullmatch(
                r"[A-Za-z0-9_-]{3,30}",
                username,
            ):

                error = (
                    "Username must be 3–30 "
                    "characters and contain only "
                    "letters, numbers, underscores "
                    "or hyphens."
                )

            elif not re.fullmatch(
                r"[^@\s]+@[^@\s]+\.[^@\s]+",
                email,
            ):

                error = (
                    "Enter a valid email address."
                )

            elif len(password) < 8:

                error = (
                    "Password must contain at "
                    "least 8 characters."
                )

            elif (
                password
                != confirm_password
            ):

                error = (
                    "Passwords do not match."
                )

            elif get_user_by_username(
                username
            ):

                error = (
                    "That username is already "
                    "registered."
                )

            elif get_user_by_email(
                email
            ):

                error = (
                    "That email address is "
                    "already registered."
                )

            else:

                password_hash = (
                    generate_password_hash(
                        password
                    )
                )

                try:

                    create_user(
                        username,
                        email,
                        password_hash,
                    )

                    success = (
                        "Account created successfully. "
                        "You can now log in."
                    )

                except sqlite3.IntegrityError:

                    error = (
                        "That username or email "
                        "is already registered."
                    )

        return render_template(
            "register.html",
            error=error,
            success=success,
        )


    # =====================================================
    # LOGIN
    # =====================================================

    @app.route(
        "/login",
        methods=[
            "GET",
            "POST",
        ],
    )
    def login():

        if session.get("user_id"):

            return redirect(
                url_for("dashboard")
            )

        error = None

        if request.method == "POST":

            email = (
                request.form.get(
                    "email",
                    "",
                )
                .strip()
                .lower()
            )

            password = request.form.get(
                "password",
                "",
            )

            user = get_user_by_email(
                email
            )

            if (
                user is None
                or not check_password_hash(
                    user["password_hash"],
                    password,
                )
            ):

                error = (
                    "Invalid email address "
                    "or password."
                )

            else:

                next_url = (
                    request.form.get(
                        "next"
                    )
                    or request.args.get(
                        "next"
                    )
                )

                # Clearing the session also invalidates
                # the pre-login CSRF token.
                session.clear()

                session.permanent = True

                session["user_id"] = (
                    user["id"]
                )

                session["username"] = (
                    user["username"]
                )

                # Generate a fresh authenticated-session
                # CSRF token.
                generate_csrf_token()

                if is_safe_local_redirect(
                    next_url
                ):

                    return redirect(
                        next_url
                    )

                return redirect(
                    url_for(
                        "dashboard"
                    )
                )

        return render_template(
            "login.html",
            error=error,
        )


    # =====================================================
    # LOGOUT
    # =====================================================

    @app.route(
        "/logout",
        methods=[
            "GET",
            "POST",
        ],
    )
    @login_required
    def logout():

        # GET only renders the confirmation page.
        # Session state is changed only by POST.
        # Global POST CSRF middleware validates the
        # token before this route executes.

        if request.method == "GET":

            return render_template(
                "logout.html"
            )

        session.clear()

        return redirect(
            url_for("home")
        )


    # =====================================================
    # RUN ASSESSMENT & BACKGROUND SCANNER
    # =====================================================

    def run_scan_worker(app_obj, scan_id, target, user_id):
        """Worker executing real passive assessment in bounded background thread."""
        with app_obj.app_context():
            try:
                def on_event(evt):
                    save_scan_event(scan_id, evt)

                # Early check for cancellation
                sc = get_scan_by_id(scan_id, user_id)
                if sc and sc.get("scan", {}).get("recon_status") == "Cancelled":
                    return

                assessment = run_assessment(target, on_event=on_event, scan_id=scan_id)

                # Check if cancelled during run
                sc = get_scan_by_id(scan_id, user_id)
                if sc and sc.get("scan", {}).get("recon_status") == "Cancelled":
                    return

                save_assessment(assessment, user_id)
            except Exception as exc:
                mark_scan_failed(scan_id, user_id, str(exc))
                save_scan_event(scan_id, {
                    "seq": 9999,
                    "t_ms": 0,
                    "type": "error",
                    "stage": "general",
                    "message": f"Assessment execution failed: {str(exc)}",
                    "check_id": None,
                    "status": "error",
                    "severity": "High",
                    "payload": {"error": str(exc)},
                })

    @app.route(
        "/scan",
        methods=[
            "GET",
            "POST",
        ],
    )
    def scan():
        # Gracefully handle GET requests to prevent 405 Method Not Allowed
        if request.method == "GET":
            if session.get("user_id"):
                return redirect(url_for("new_assessment"))
            return redirect(url_for("login", next=url_for("new_assessment")))

        is_ajax = (
            request.is_json
            or request.headers.get("X-Requested-With") == "XMLHttpRequest"
            or request.accept_mimetypes.best == "application/json"
            or request.headers.get("Accept") == "application/json"
            or request.form.get("async") == "1"
        )

        target = request.json.get("target", "") if request.is_json else request.form.get("target", "")
        target = (target or "").strip()

        # Preserve intended target safely across authentication flow
        if session.get("user_id") is None:
            if is_ajax:
                return jsonify({"error": "Authentication required."}), 401
            if target:
                return redirect(url_for("login", next=url_for("new_assessment", target=target)))
            return redirect(url_for("login", next=url_for("new_assessment")))

        user_id = session["user_id"]

        if not target:
            if is_ajax:
                return jsonify({"error": "Target cannot be blank."}), 400
            return render_template("new_assessment.html", error="Target cannot be blank.", target=target)

        try:
            from cyberrecon.scanner.target import normalize_target
            normalized = normalize_target(target)
        except Exception as exc:
            if is_ajax:
                return jsonify({"error": f"Invalid target: {str(exc)}"}), 400
            return render_template("new_assessment.html", error=f"Invalid target: {str(exc)}", target=target)

        # Check concurrency limit: max 2 running scans per user
        active_count = count_active_scans_for_user(user_id)
        if active_count >= 2:
            limit_msg = "Concurrent scan limit reached (maximum 2 active scans per user). Please wait for an existing scan to finish."
            if is_ajax:
                return jsonify({"error": limit_msg}), 429
            return render_template("new_assessment.html", error=limit_msg, target=target)

        # Synchronous fallback for legacy test fixtures running in TESTING mode without async flag
        if app.config.get("TESTING") and not is_ajax:
            try:
                assessment = run_assessment(normalized)
                save_assessment(assessment, user_id)
                return render_template(
                    "results.html",
                    assessment=assessment,
                    **assessment,
                )
            except ValueError as error:
                return render_template(
                    "new_assessment.html",
                    error=str(error),
                    target=target,
                    check_count=SECURITY_CHECK_COUNT,
                )

        # Production and Scan theater asynchronous flow
        from cyberrecon.scanner.assessment import generate_scan_id
        from cyberrecon.scanner.target import resolve_target_addresses, is_lab_target, get_lab_mode_config
        is_lab_target_scan = False
        try:
            if get_lab_mode_config()["enabled"]:
                parsed_t = urlsplit(normalized)
                if parsed_t.hostname:
                    addrs = resolve_target_addresses(parsed_t.hostname)
                    is_lab_target_scan = is_lab_target(parsed_t.hostname, addrs)
        except Exception:
            pass

        scan_id = generate_scan_id()
        create_pending_scan(scan_id, normalized, user_id, lab_mode=1 if is_lab_target_scan else 0)

        # Submit background assessment
        scan_thread_pool.submit(run_scan_worker, app, scan_id, normalized, user_id)

        if is_ajax:
            return jsonify({
                "scan_id": scan_id,
                "status": "Running",
                "target": normalized,
            }), 201

        return redirect(url_for("new_assessment", scan_id=scan_id))


    @app.route("/api/scans/<scan_id>/events", methods=["GET"])
    @login_required
    def get_scan_events_api(scan_id):
        """Owner-only parameterized API endpoint for live telemetry events."""
        user_id = session["user_id"]
        stored = get_scan_by_id(scan_id, user_id)
        if not stored:
            return jsonify({"error": "Assessment not found"}), 404

        scan_info = stored["scan"]
        findings = stored["findings"]

        try:
            after_seq = int(request.args.get("after", 0))
        except (ValueError, TypeError):
            after_seq = 0

        events = get_scan_events(scan_id, after_seq=after_seq)
        next_seq = max([e["seq"] for e in events] + [after_seq])

        status = scan_info.get("recon_status", "Running")
        is_complete = status in ("Completed", "Failed", "Cancelled")

        score = None
        grade = None
        comparison_text = None
        score_improved = False

        counts = None
        if status == "Completed":
            try:
                model = build_report_model(scan_id, user_id=user_id)
                score = model["score"]
                grade = model["grade"]
                counts = model["counts"]
                if model.get("previous_comparison"):
                    comparison_text = model["previous_comparison"]["summary"]
                    score_improved = model["previous_comparison"]["score_delta"] > 0
            except Exception:
                is_http = not bool(scan_info.get("https_enabled"))
                is_lab = bool(scan_info.get("lab_mode"))
                score_data = calculate_posture_score(findings, is_http=is_http, is_lab=is_lab)
                score = score_data["score"]
                grade = score_data["grade"]

                prev = get_previous_target_scan(user_id, scan_info["target"], scan_id)
                if prev:
                    delta = score - prev["score"]
                    if delta > 0:
                        comparison_text = f"+{delta} vs your last scan of this target"
                        score_improved = True
                    elif delta == 0:
                        comparison_text = "Same score as your last scan of this target"
                    else:
                        comparison_text = f"{delta} vs your last scan of this target"

        return jsonify({
            "scan_id": scan_id,
            "target": scan_info.get("target"),
            "status": status,
            "events": events,
            "next_seq": next_seq,
            "is_complete": is_complete,
            "score": score,
            "grade": grade,
            "counts": counts,
            "duration_ms": scan_info.get("duration_ms"),
            "comparison_text": comparison_text,
            "score_improved": score_improved,
            "error": scan_info.get("server") if status == "Failed" else None,
        })


    @app.route("/api/scans/<scan_id>/cancel", methods=["POST"])
    @login_required
    def cancel_scan_api(scan_id):
        """Owner-only best-effort scan cancellation endpoint."""
        user_id = session["user_id"]
        stored = get_scan_by_id(scan_id, user_id)
        if not stored:
            return jsonify({"error": "Assessment not found"}), 404

        cancelled = cancel_scan(scan_id, user_id)
        save_scan_event(scan_id, {
            "seq": 9999,
            "t_ms": 0,
            "type": "error",
            "stage": "general",
            "message": "Assessment cancelled by user.",
            "check_id": None,
            "status": "cancelled",
            "severity": None,
            "payload": {},
        })
        return jsonify({
            "status": "cancelled" if cancelled else "already_finished",
            "scan_id": scan_id,
        })


    # =====================================================
    # DASHBOARD
    # =====================================================

    @app.route("/dashboard")
    @login_required
    def dashboard():
        date_range = request.args.get("range", "all").strip().lower()
        if date_range not in ("24h", "7d", "30d", "all"):
            date_range = "all"

        target_filter = request.args.get("target", "all").strip()
        severity_filter = request.args.get("severity", "all").strip()
        include_lab = request.args.get("include_lab", "0").strip() == "1"

        analytics = (
            get_dashboard_analytics(
                session["user_id"],
                date_range=date_range,
                target_filter=target_filter,
                severity_filter=severity_filter,
                include_lab=include_lab,
            )
        )

        return render_template(
            "dashboard.html",
            analytics=analytics,
            active_range=date_range,
            target_filter=target_filter,
            severity_filter=severity_filter,
            include_lab=include_lab,
        )


    # =====================================================
    # DASHBOARD REST APIS (CROSS-FILTERING & ASYNC DATA)
    # =====================================================

    @app.route("/api/dashboard/summary")
    @login_required
    def api_dashboard_summary():
        user_id = session.get("user_id")
        date_range = request.args.get("range", "all").strip().lower()
        target_filter = request.args.get("target", "all").strip()
        severity_filter = request.args.get("severity", "all").strip()
        include_lab = request.args.get("include_lab", "0").strip() == "1"

        valid_ranges = {"24h", "7d", "30d", "all"}
        valid_severities = {"all", "High", "Medium", "Low", "Info"}

        if date_range not in valid_ranges:
            return jsonify({"error": "Invalid date range parameter", "valid": list(valid_ranges)}), 400

        if severity_filter not in valid_severities:
            return jsonify({"error": "Invalid severity filter parameter", "valid": list(valid_severities)}), 400

        if len(target_filter) > 255 or any(c in target_filter for c in ("\r", "\n", "<", ">", '"', "'", "\\")):
            return jsonify({"error": "Invalid target filter parameter"}), 400

        data = get_dashboard_analytics(
            user_id,
            date_range=date_range,
            target_filter=target_filter,
            severity_filter=severity_filter,
            include_lab=include_lab,
        )
        return jsonify(data)


    @app.route("/api/dashboard/timeseries")
    @login_required
    def api_dashboard_timeseries():
        user_id = session.get("user_id")
        date_range = request.args.get("range", "all").strip().lower()
        target_filter = request.args.get("target", "all").strip()
        include_lab = request.args.get("include_lab", "0").strip() == "1"

        valid_ranges = {"24h", "7d", "30d", "all"}
        if date_range not in valid_ranges:
            return jsonify({"error": "Invalid date range parameter", "valid": list(valid_ranges)}), 400

        if len(target_filter) > 255 or any(c in target_filter for c in ("\r", "\n", "<", ">", '"', "'", "\\")):
            return jsonify({"error": "Invalid target filter parameter"}), 400

        data = get_dashboard_analytics(
            user_id,
            date_range=date_range,
            target_filter=target_filter,
            include_lab=include_lab,
        )
        return jsonify({
            "timeseries": data.get("timeseries_points", []),
            "date_range": date_range,
            "target": target_filter,
        })


    @app.route("/api/dashboard/matrix")
    @login_required
    def api_dashboard_matrix():
        user_id = session.get("user_id")
        target_filter = request.args.get("target", "all").strip()

        if len(target_filter) > 255 or any(c in target_filter for c in ("\r", "\n", "<", ">", '"', "'", "\\")):
            return jsonify({"error": "Invalid target filter parameter"}), 400

        data = get_dashboard_analytics(
            user_id,
            target_filter=target_filter,
        )
        return jsonify({
            "checks": data.get("matrix_checks", []),
            "matrix": data.get("security_matrix", {}),
        })



    # =====================================================
    # HISTORY
    # =====================================================

    @app.route("/history")
    @login_required
    def history():

        scans = get_scan_history(
            session["user_id"]
        )

        return render_template(
            "history.html",
            scans=scans,
        )


    # =====================================================
    # CANONICAL ASSESSMENT REPORT & ARCHIVE
    # =====================================================

    @app.route("/assessments/<scan_id>")
    @app.route("/history/<scan_id>")
    @login_required
    def scan_detail(scan_id):
        user_id = session["user_id"]
        stored_assessment = get_scan_by_id(scan_id, user_id)

        if stored_assessment is None:
            return render_template("404.html", resource="Assessment"), 404

        # When a browser navigates to legacy /history/<id>, redirect 301 to canonical /assessments/<id>
        if request.path.startswith("/history/") and (
            request.headers.get("Sec-Fetch-Mode") == "navigate"
            or request.args.get("legacy_redirect") == "1"
        ):
            return redirect(f"/assessments/{scan_id}", 301)

        model = build_report_model(scan_id, user_id=user_id)
        scan_record = model
        sorted_findings = model["findings"]
        posture_data = model["posture"]
        score_waterfall = model["waterfall"]
        error_page_notice = model["error_page_notice"]
        verdict = model["verdict_title"]

        # Replay strip from stored scan_events
        events = get_scan_events(scan_id)
        stage_names = [
            ("validate", "Target Validation"),
            ("dns", "DNS Resolution"),
            ("connect", "Connect & TLS"),
            ("fetch", "Fetch Response"),
            ("collect", "Header Analysis"),
            ("checks", "18 Security Checks"),
        ]
        replay_stages = []
        if events:
            stage_starts = {}
            stage_dones = {}
            for ev in events:
                st = ev.get("stage")
                etype = ev.get("type")
                t_val = ev.get("t_ms", 0)
                if etype == "stage_start" and st not in stage_starts:
                    stage_starts[st] = t_val
                elif etype in ("stage_done", "error") and st:
                    stage_dones[st] = t_val

            for st_key, st_label in stage_names:
                t_start = stage_starts.get(st_key, 0)
                t_end = stage_dones.get(st_key, t_start)
                dur = max(1, round(t_end - t_start))
                replay_stages.append({
                    "stage": st_key,
                    "label": st_label,
                    "duration_ms": dur,
                    "status": "done" if st_key in stage_dones else "done",
                })
        else:
            tot = scan_record.get("duration_ms", 300) or 300
            replay_stages = [
                {"stage": "validate", "label": "Target Validation", "duration_ms": 2, "status": "done"},
                {"stage": "dns", "label": "DNS Resolution", "duration_ms": max(5, round(tot * 0.1)), "status": "done"},
                {"stage": "connect", "label": "Connect & TLS", "duration_ms": max(15, round(tot * 0.25)), "status": "done"},
                {"stage": "fetch", "label": "Fetch Response", "duration_ms": max(20, round(tot * 0.4)), "status": "done"},
                {"stage": "collect", "label": "Header Analysis", "duration_ms": max(5, round(tot * 0.1)), "status": "done"},
                {"stage": "checks", "label": "18 Security Checks", "duration_ms": max(10, round(tot * 0.15)), "status": "done"},
            ]

        # Categorize findings into the 6 canonical assessment categories
        grouped_findings = {cat: [] for cat in CANONICAL_CATEGORIES}
        for f in sorted_findings:
            raw_cat = f.get("category", "Browser Security")
            if raw_cat in grouped_findings:
                grouped_findings[raw_cat].append(f)
            else:
                grouped_findings.setdefault("Browser Security", []).append(f)

        passed_checks = model["passed_checks"]
        na_checks = model["na_checks"]
        previous_scan = model.get("previous_comparison")

        fixit_kit = generate_fixit_kit(
            target=scan_record.get("target", ""),
            findings=sorted_findings,
            stack="nginx",
            https_enabled=scan_record.get("https_enabled"),
        )

        return render_template(
            "scan_detail.html",
            model=model,
            scan=scan_record,
            findings=sorted_findings,
            posture_data=posture_data,
            score_waterfall=score_waterfall,
            replay_stages=replay_stages,
            error_page_notice=error_page_notice,
            verdict=verdict,
            grouped_findings=grouped_findings,
            passed_checks=passed_checks,
            na_checks=na_checks,
            previous_scan=previous_scan,
            score_version=model["score_version"],
            fixit_kit=fixit_kit,
        )


    # Canonical alias and redirect for old /scan/<id> and /canonical_assessment_report/<id>
    @app.route("/canonical_assessment_report/<scan_id>")
    @app.route("/scan/<scan_id>")
    @login_required
    def legacy_scan_detail_redirect(scan_id):
        """Redirect legacy scan URLs to canonical /assessments/<scan_id>."""
        return redirect(f"/assessments/{scan_id}", 301)


    @app.route("/assessments/<scan_id>/delete", methods=["POST"])
    @login_required
    def delete_assessment_route(scan_id):
        """Delete an individual assessment with CSRF protection."""
        user_id = session["user_id"]
        delete_assessment_by_id(scan_id, user_id)
        return redirect(url_for("history"))


    @app.route("/assessments/<scan_id>/export.json")
    @login_required
    def export_assessment_json(scan_id):
        """Download complete assessment details as structured JSON."""
        user_id = session["user_id"]
        stored_assessment = get_scan_by_id(scan_id, user_id)
        if not stored_assessment:
            return render_template("404.html", resource="Assessment"), 404

        model = build_report_model(scan_id, user_id=user_id)
        events = get_scan_events(scan_id)

        payload = dict(model)
        payload["events"] = events
        payload["exported_at"] = datetime.now(timezone.utc).isoformat()
        payload["metadata"] = dict(stored_assessment["scan"])
        payload["target_facts"] = {
            "ip_address": model["ip_address"],
            "final_url": model["final_url"],
            "http_status": model["http_status"],
            "https_enabled": model["https_enabled"],
            "server": model["server"],
            "content_type": model["content_type"],
            "duration_ms": model["duration_ms"],
            "redirect_count": model["redirect_count"],
        }
        payload["score_breakdown"] = model["waterfall"]
        payload["score_waterfall"] = model["waterfall"]

        res = jsonify(payload)
        filename = sanitize_export_filename(
            model["target"],
            scan_id,
            model["started_at"],
            "json",
        )
        res.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        res.headers["Content-Type"] = "application/json"
        return res

    @app.route("/assessments/latest/export.pdf")
    @login_required
    def export_latest_assessment_pdf():
        """Download latest assessment report as native PDF."""
        user_id = session["user_id"]
        scans = get_scan_history(user_id=user_id, limit=1)
        if not scans:
            return redirect(url_for("new_assessment"))
        return redirect(url_for("export_assessment_pdf", scan_id=scans[0]["scan_id"]))

    @app.route("/api/palette/recent")
    def palette_recent_items():
        """Tenant-scoped recent scans and targets for command palette."""
        user_id = session.get("user_id")
        if not user_id:
            return jsonify({"scans": [], "targets": []})
        scans = get_scan_history(user_id=user_id, limit=5)
        targets_summary = get_user_targets_summary(user_id)
        scan_items = []
        for s in scans:
            scan_items.append({
                "id": s["scan_id"],
                "target": s["target"],
                "score": s.get("score"),
                "grade": s.get("grade"),
                "url": url_for("scan_detail", scan_id=s["scan_id"]),
            })
        target_items = []
        raw_targets = targets_summary if isinstance(targets_summary, list) else (targets_summary.get("targets", []) if isinstance(targets_summary, dict) else [])
        for t in raw_targets[:5]:
            domain = t.get("domain") or t.get("url") or ""
            target_items.append({
                "domain": domain,
                "scans_count": len(t.get("scans", [])) if "scans" in t else t.get("scans_count", 0),
                "last_score": t.get("latest_score", t.get("last_score")),
                "url": url_for("new_assessment", target=domain),
            })
        return jsonify({"scans": scan_items, "targets": target_items})

    @app.route("/assessments/<scan_id>/export.pdf")
    @login_required
    def export_assessment_pdf(scan_id):
        """Download assessment report as native PDF."""
        user_id = session["user_id"]
        stored_assessment = get_scan_by_id(scan_id, user_id)
        if not stored_assessment:
            return render_template("404.html", resource="Assessment"), 404

        model = build_report_model(scan_id, user_id=user_id)
        pdf_bytes = generate_pdf_report(
            dict(stored_assessment["scan"]),
            stored_assessment["findings"],
            model["posture"],
            report_model=model,
        )
        res = make_response(pdf_bytes)
        filename = sanitize_export_filename(
            model["target"],
            scan_id,
            model["started_at"],
            "pdf",
        )
        res.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        res.headers["Content-Type"] = "application/pdf"
        return res

    @app.route("/assessments/<scan_id>/export.csv")
    @login_required
    def export_assessment_csv(scan_id):
        """Download assessment findings as CSV with formula injection defense."""
        user_id = session["user_id"]
        stored_assessment = get_scan_by_id(scan_id, user_id)
        if not stored_assessment:
            return render_template("404.html", resource="Assessment"), 404

        model = build_report_model(scan_id, user_id=user_id)
        csv_text = generate_csv_report(
            dict(stored_assessment["scan"]),
            stored_assessment["findings"],
            model["posture"],
        )
        res = make_response(csv_text)
        filename = sanitize_export_filename(
            model["target"],
            scan_id,
            model["started_at"],
            "csv",
        )
        res.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        res.headers["Content-Type"] = "text/csv; charset=utf-8"
        return res

    @app.route("/history/<scan_id>/report")
    @app.route("/assessments/<scan_id>/report")
    @app.route("/assessments/<scan_id>/export.html")
    @login_required
    def assessment_report(scan_id):
        """Download standalone HTML assessment report."""
        user_id = session["user_id"]
        stored_assessment = get_scan_by_id(scan_id, user_id)
        if stored_assessment is None:
            return render_template("404.html", resource="Report"), 404

        model = build_report_model(scan_id, user_id=user_id)
        fixit_kit = generate_fixit_kit(
            target=model["target"],
            findings=model["findings"],
            stack="nginx",
            https_enabled=model.get("https_enabled"),
        )
        rendered_report = render_template(
            "report.html",
            model=model,
            scan=model,
            findings=model["findings"],
            posture_data=model["posture"],
            score_waterfall=model["waterfall"],
            passed_checks=model["passed_checks"],
            error_page_notice=model["error_page_notice"],
            severity_summary=model["counts"],
            do_these_first=model["do_these_first"],
            previous_comparison=model["previous_comparison"],
            fingerprint=model["fingerprint"],
            verdict_summary=model["verdict_summary"],
            fixit_kit=fixit_kit,
        )

        response = make_response(rendered_report)
        filename = sanitize_export_filename(
            model["target"],
            scan_id,
            model["started_at"],
            "html",
        )
        response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        response.headers["Content-Type"] = "text/html; charset=utf-8"
        return response


    # =====================================================
    # FIX-IT KIT (CONFIG GENERATOR)
    # =====================================================

    ALLOWED_FIXIT_STACKS = {"nginx", "apache", "express", "nextjs", "vercel", "netlify", "cloudflare"}
    ALLOWED_BOOLEAN_VALUES = {True, False, 1, 0, "1", "0", "true", "false", "yes", "no", "on", "off", None}

    def _sanitize_fixit_download_filename(fname: str) -> str:
        clean = re.sub(r'[^a-zA-Z0-9_\-\.]', '_', fname or 'config.txt')
        clean = clean.replace('..', '')
        if clean == '.htaccess':
            return '.htaccess'
        if not clean or clean.startswith('.'):
            clean = 'security-headers.txt'
        return clean

    @app.route("/assessments/latest/fixes")
    @login_required
    def latest_fixit_kit_action():
        """Open Fix-it Kit modal for latest assessment report."""
        user_id = session["user_id"]
        scans = get_scan_history(user_id=user_id, limit=1)
        if not scans:
            return redirect(url_for("new_assessment"))
        return redirect(url_for("view_assessment", scan_id=scans[0]["scan_id"]) + "?open_fixes=1")

    @app.route("/api/assessments/<scan_id>/fixit-kit", methods=["GET", "POST"])
    @login_required
    def fixit_kit_api(scan_id):
        """Owner-only parameterized API endpoint for Fix-it Kit hardened config generation."""
        user_id = session["user_id"]
        stored = get_scan_by_id(scan_id, user_id)
        if not stored:
            return jsonify({"error": "Assessment not found"}), 404

        scan_info = stored["scan"]
        findings = stored["findings"]

        if request.is_json and request.method == "POST":
            data = request.get_json(silent=True) or {}
        else:
            data = request.args

        # Validate stack against allowlist
        raw_stack = data.get("stack", "nginx")
        canon_stack = normalize_stack_name(raw_stack)
        if not canon_stack or (canon_stack not in ALLOWED_FIXIT_STACKS and str(raw_stack).strip().lower() not in ALLOWED_FIXIT_STACKS):
            return jsonify({"error": f"Invalid stack '{raw_stack}'. Allowed stacks: {sorted(ALLOWED_FIXIT_STACKS)}"}), 400

        # Validate toggles against boolean allowlist
        toggle_keys = ["include_all", "enforce_csp", "enable_hsts_preload", "enable_coop", "enable_corp", "enable_coep"]
        for t_key in toggle_keys:
            if t_key in data:
                val = data.get(t_key)
                if val not in ALLOWED_BOOLEAN_VALUES and str(val).lower() not in ("true", "false", "1", "0", "yes", "no", "on", "off"):
                    return jsonify({"error": f"Invalid boolean value for toggle '{t_key}'"}), 400

        def _get_bool(key: str, default: bool = False) -> bool:
            val = data.get(key)
            if val is None:
                return default
            if isinstance(val, bool):
                return val
            return str(val).lower() in ("1", "true", "yes", "on")

        include_all = _get_bool("include_all", False)
        enforce_csp = _get_bool("enforce_csp", False)
        enable_hsts_preload = _get_bool("enable_hsts_preload", False)
        enable_coop = _get_bool("enable_coop", False)
        enable_corp = _get_bool("enable_corp", False)
        enable_coep = _get_bool("enable_coep", False)

        kit = generate_fixit_kit(
            target=scan_info.get("target", ""),
            findings=findings,
            stack=canon_stack,
            include_all=include_all,
            enforce_csp=enforce_csp,
            enable_hsts_preload=enable_hsts_preload,
            enable_coop=enable_coop,
            enable_corp=enable_corp,
            enable_coep=enable_coep,
            https_enabled=scan_info.get("https_enabled"),
        )
        return jsonify(kit)

    @app.route("/assessments/<scan_id>/fixit-kit/download", methods=["GET"])
    @login_required
    def fixit_kit_download(scan_id):
        """Direct file download of generated hardened configuration."""
        user_id = session["user_id"]
        stored = get_scan_by_id(scan_id, user_id)
        if not stored:
            return render_template("404.html", resource="Assessment"), 404

        scan_info = stored["scan"]
        findings = stored["findings"]

        # Validate stack against allowlist
        raw_stack = request.args.get("stack", "nginx")
        canon_stack = normalize_stack_name(raw_stack)
        if not canon_stack or (canon_stack not in ALLOWED_FIXIT_STACKS and str(raw_stack).strip().lower() not in ALLOWED_FIXIT_STACKS):
            return jsonify({"error": f"Invalid stack '{raw_stack}'. Allowed stacks: {sorted(ALLOWED_FIXIT_STACKS)}"}), 400

        # Validate toggles against boolean allowlist
        toggle_keys = ["include_all", "enforce_csp", "enable_hsts_preload", "enable_coop", "enable_corp", "enable_coep"]
        for t_key in toggle_keys:
            if t_key in request.args:
                val = request.args.get(t_key)
                if val not in ALLOWED_BOOLEAN_VALUES and str(val).lower() not in ("true", "false", "1", "0", "yes", "no", "on", "off"):
                    return jsonify({"error": f"Invalid boolean value for toggle '{t_key}'"}), 400

        def _get_bool(key: str, default: bool = False) -> bool:
            val = request.args.get(key)
            if val is None:
                return default
            return str(val).lower() in ("1", "true", "yes", "on")

        include_all = _get_bool("include_all", False)
        enforce_csp = _get_bool("enforce_csp", False)
        enable_hsts_preload = _get_bool("enable_hsts_preload", False)
        enable_coop = _get_bool("enable_coop", False)
        enable_corp = _get_bool("enable_corp", False)
        enable_coep = _get_bool("enable_coep", False)

        kit = generate_fixit_kit(
            target=scan_info.get("target", ""),
            findings=findings,
            stack=canon_stack,
            include_all=include_all,
            enforce_csp=enforce_csp,
            enable_hsts_preload=enable_hsts_preload,
            enable_coop=enable_coop,
            enable_corp=enable_corp,
            enable_coep=enable_coep,
            https_enabled=scan_info.get("https_enabled"),
        )
        download_name = _sanitize_fixit_download_filename(kit.get("download_filename") or kit["filename"])
        response = make_response(kit["content"])
        response.headers["Content-Disposition"] = f'attachment; filename="{download_name}"'
        response.headers["Content-Type"] = "text/plain; charset=utf-8"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response



    # =====================================================
    # TARGETS DIRECTORY (/targets)
    # =====================================================

    @app.route("/targets")
    @login_required
    def targets_list():
        user_id = session["user_id"]
        targets = get_user_targets_summary(user_id)
        return render_template("targets.html", targets=targets)


    # =====================================================
    # SETTINGS (/settings)
    # =====================================================

    @app.route("/settings", methods=["GET", "POST"])
    @login_required
    def settings_view():
        user_id = session["user_id"]
        user = get_user_by_id(user_id)
        pw_error = None
        pw_success = None
        active_tab = request.args.get("tab", "profile")

        if request.method == "POST":
            action = request.form.get("action", "change_password")
            if action == "change_password":
                active_tab = "password"
                current_pw = request.form.get("current_password", "")
                new_pw = request.form.get("new_password", "")
                confirm_pw = request.form.get("confirm_password", "")

                user_creds = get_user_by_email(user["email"])
                if not user_creds or not check_password_hash(user_creds["password_hash"], current_pw):
                    pw_error = "Current password is incorrect."
                elif len(new_pw) < 8:
                    pw_error = "New password must be at least 8 characters long."
                elif new_pw != confirm_pw:
                    pw_error = "New passwords do not match."
                else:
                    update_user_password(user["id"], generate_password_hash(new_pw))
                    pw_success = "Password successfully changed."

        return render_template(
            "settings.html",
            user=user,
            pw_error=pw_error,
            pw_success=pw_success,
            active_tab=active_tab,
        )


    @app.route("/settings/export")
    @login_required
    def settings_export_archive():
        data = export_user_data(session["user_id"])
        if not data:
            return jsonify({"error": "User not found"}), 404
        res = jsonify(data)
        res.headers["Content-Disposition"] = 'attachment; filename="CyberRecon_DataExport.json"'
        return res


    @app.route("/settings/delete-account", methods=["POST"])
    @login_required
    def settings_delete_account_action():
        user = get_user_by_id(session["user_id"])
        pw = request.form.get("password", "")
        if not check_password_hash(user["password_hash"], pw):
            return render_template(
                "settings.html",
                user=user,
                account_delete_error="Incorrect password. Account deletion aborted.",
                active_tab="data",
            )
        delete_user_account(user["id"])
        session.clear()
        return redirect(url_for("home"))


    @app.route("/history/bulk-delete", methods=["POST"])
    @login_required
    def history_bulk_delete_action():
        scan_ids = request.form.getlist("scan_ids")
        if scan_ids:
            bulk_delete_assessments(scan_ids, session["user_id"])
        return redirect(url_for("history"))


    # =====================================================
    # HISTORICAL COMPARISON (/compare)
    # =====================================================

    @app.route("/compare")
    @login_required
    def compare_scans():
        user_id = session["user_id"]
        scans = get_completed_scans(user_id)

        target_filter = request.args.get("target")
        baseline_id = request.args.get("baseline") or request.args.get("scan_a")
        current_id = request.args.get("current") or request.args.get("scan_b")

        # Group available scans by target
        scans_by_target = {}
        for s in scans:
            tgt = s["target"]
            if tgt not in scans_by_target:
                scans_by_target[tgt] = []
            scans_by_target[tgt].append(s)

        # Preselect target if query passed
        if not target_filter and baseline_id:
            b_scan = get_scan_by_id(baseline_id, user_id)
            if b_scan:
                target_filter = b_scan["scan"]["target"]

        # Default to first target with 2+ scans if no target passed
        if not target_filter:
            for tgt, t_scans in scans_by_target.items():
                if len(t_scans) >= 2:
                    target_filter = tgt
                    break

        available_target_scans = scans_by_target.get(target_filter, []) if target_filter else []

        # Auto-prefill latest 2 scans if baseline/current not explicitly set
        if target_filter and len(available_target_scans) >= 2 and not (baseline_id and current_id):
            current_id = available_target_scans[0]["scan_id"]
            baseline_id = available_target_scans[1]["scan_id"]

        comparison = None
        comparison_error = None
        transition_matrix = []
        baseline_score = None
        current_score = None
        score_delta = 0

        if baseline_id and current_id:
            baseline_assessment = get_scan_by_id(baseline_id, user_id)
            current_assessment = get_scan_by_id(current_id, user_id)

            if baseline_assessment is None or current_assessment is None:
                comparison_error = "One or both stored assessments could not be found."
            elif baseline_id == current_id:
                comparison_error = "Please select two different assessments to compare."
            else:
                try:
                    comparison = compare_assessments(baseline_assessment, current_assessment)
                    
                    # Compute scores & transition matrix
                    baseline_score = calculate_posture_score(baseline_assessment["findings"])
                    current_score = calculate_posture_score(current_assessment["findings"])
                    score_delta = current_score["score"] - baseline_score["score"]

                    b_find_map = {f["finding_code"]: f for f in baseline_assessment["findings"]}
                    c_find_map = {f["finding_code"]: f for f in current_assessment["findings"]}

                    for chk in CHECK_REGISTRY:
                        cid = chk["id"]
                        was_fail = cid in b_find_map
                        is_fail = cid in c_find_map

                        if was_fail and not is_fail:
                            st = "Resolved"
                            bdg = "badge-pass"
                        elif not was_fail and is_fail:
                            st = "New"
                            bdg = "badge-high"
                        elif was_fail and is_fail:
                            st = "Persistent"
                            bdg = "badge-medium"
                        else:
                            st = "Pass"
                            bdg = "badge-subtle"

                        transition_matrix.append({
                            "id": chk["id"],
                            "name": chk["name"],
                            "category": chk["high_level_category"],
                            "severity": chk["severity"],
                            "status": st,
                            "badge": bdg,
                            "baseline_status": "Fail" if was_fail else "Pass",
                            "current_status": "Fail" if is_fail else "Pass",
                        })

                except ValueError as error:
                    comparison_error = str(error)

        return render_template(
            "compare.html",
            scans=scans,
            scans_by_target=scans_by_target,
            target_filter=target_filter,
            target_scans=available_target_scans,
            comparison=comparison,
            comparison_error=comparison_error,
            selected_baseline=baseline_id,
            selected_current=current_id,
            baseline_score=baseline_score,
            current_score=current_score,
            score_delta=score_delta,
            transition_matrix=transition_matrix,
        )


    # =====================================================
    # BRANDED ERROR HANDLERS
    # =====================================================

    @app.errorhandler(404)
    def page_not_found(error):
        return render_template("404.html"), 404


    @app.errorhandler(500)
    def internal_server_error(error):
        import traceback
        traceback.print_exc()
        return render_template("500.html"), 500


    return app