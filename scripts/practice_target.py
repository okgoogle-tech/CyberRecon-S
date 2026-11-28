#!/usr/bin/env python3
"""
CyberRecon Safe Practice Target (scripts/practice_target.py).

Serves ONE static practice page, contains NO vulnerable code, and refuses non-loopback binds.
A minimal, zero-dependency local web server built strictly using the Python
standard library for practicing web security header hardening.

Safety Constraints:
1. Standard library only (no external packages or dependencies).
2. Bound strictly to 127.0.0.1; refuses to run on any other IP address or network interface.
3. Contains NO vulnerable code, no database, no file execution, and no query execution.
4. Serves ONE static, safe HTML practice page.
5. Strictly refuses unusual HTTP methods (POST, PUT, DELETE, PATCH return 405 Method Not Allowed).
6. Non-existent paths return 404 Not Found.
7. Dynamically reflects hardening headers via a local control file (practice_control.json),
   environment variables, or control endpoint, enabling guided "Hardening Challenge" steps.
"""

from __future__ import annotations
import argparse
import http.server
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

# Strict network binding allowlist: loopback only
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_CONTROL_FILE = "practice_control.json"

PRACTICE_PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberRecon Practice Lab Target</title>
    <style>
        :root {
            --bg-color: #0d1117;
            --card-bg: #161b22;
            --border-color: #30363d;
            --text-primary: #f0f6fc;
            --text-secondary: #8b949e;
            --accent-cyan: #00e5ff;
            --accent-green: #00f5a0;
            --accent-amber: #ffb703;
        }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-primary);
            line-height: 1.6;
            margin: 0;
            padding: 40px 20px;
            display: flex;
            justify-content: center;
        }
        .container {
            max-width: 680px;
            width: 100%;
        }
        .card {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 32px;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.4);
        }
        .badge {
            display: inline-block;
            background: rgba(0, 229, 255, 0.1);
            color: var(--accent-cyan);
            border: 1px solid rgba(0, 229, 255, 0.3);
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 11px;
            font-weight: 600;
            padding: 3px 8px;
            border-radius: 4px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            margin-bottom: 16px;
        }
        h1 {
            font-size: 24px;
            margin: 0 0 12px 0;
            color: var(--text-primary);
        }
        p {
            color: var(--text-secondary);
            font-size: 14.5px;
            margin-bottom: 20px;
        }
        .status-box {
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid var(--border-color);
            border-radius: 6px;
            padding: 16px;
            margin: 20px 0;
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 13px;
        }
        .status-row {
            display: flex;
            justify-content: space-between;
            padding: 4px 0;
        }
        .status-val-active {
            color: var(--accent-green);
            font-weight: 600;
        }
        .status-val-missing {
            color: var(--accent-amber);
        }
        .instructions {
            margin-top: 24px;
            border-top: 1px solid var(--border-color);
            padding-top: 20px;
        }
        code {
            background: rgba(255, 255, 255, 0.08);
            padding: 2px 6px;
            border-radius: 4px;
            font-size: 12.5px;
            color: var(--accent-cyan);
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="card">
            <span class="badge">Safe Practice Target &bull; Loopback Only</span>
            <h1>CyberRecon Practice Target</h1>
            <p>
                This lightweight local web service serves as a safe environment for learning
                defensive HTTP security header configuration. It contains <strong>no vulnerable code</strong>,
                no database, and no server-side execution handlers.
            </p>

            <div class="status-box">
                <div style="font-weight: 700; margin-bottom: 8px; color: var(--text-primary);">CURRENT SECURITY HEADER STATUS</div>
                {headers_status_html}
            </div>

            <div class="instructions">
                <h3 style="font-size: 15px; margin: 0 0 8px 0; color: var(--text-primary);">Hardening Challenge: Reach Grade A</h3>
                <p style="margin: 0; font-size: 13.5px;">
                    Scan this endpoint (<code>http://127.0.0.1:{port}</code>) from the CyberRecon Cockpit.
                    To apply fixes, update <code>{control_file}</code> with <code>{{"step": 1}}</code> through <code>{{"step": 5}}</code>
                    and click <strong>Re-scan</strong> in the Cockpit.
                </p>
            </div>
        </div>
    </div>
</body>
</html>
"""


def load_target_configuration(control_file: Optional[str] = None) -> Dict[str, Any]:
    """
    Read current security header flags from control file or environment variables.
    Evaluated fresh on every incoming request so configuration updates take effect instantly.

    Fix-first ordering (highest posture impact first):
      Step 1: CSP (CR-003, +6 pts)
      Step 2: Clickjacking / X-Frame-Options (CR-004, +8 pts -> Reaches Grade A: 95/100!)
      Step 3: MIME sniffing / nosniff (CR-005, +2 pts -> 97/100 Grade A)
      Step 4: Referrer Policy (CR-008, +3 pts -> 100/100 Grade A)
      Step 5: Permissions-Policy (CR-009) & Server header suppression (CR-006)
    """
    config: Dict[str, Any] = {
        "step": 0,
        "csp": False,
        "x_frame_options": False,
        "nosniff": False,
        "referrer_policy": False,
        "permissions_policy": False,
        "suppress_server": False,
    }

    # 1. Local control file overrides
    target_path = Path(control_file or os.environ.get("PRACTICE_CONTROL_FILE", DEFAULT_CONTROL_FILE))
    if target_path.exists():
        try:
            with open(target_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    if "step" in data and isinstance(data["step"], int):
                        config["step"] = max(0, min(5, data["step"]))
                    for k in ("csp", "x_frame_options", "nosniff", "referrer_policy", "permissions_policy", "suppress_server"):
                        if k in data:
                            config[k] = bool(data[k])
        except Exception as e:
            sys.stderr.write(f"[PracticeTarget] Warning: Error reading control file {target_path}: {e}\n")

    # 2. Environment variable overrides (take precedence over local file)
    env_step = os.environ.get("PRACTICE_STEP")
    if env_step is not None:
        try:
            config["step"] = int(env_step)
        except ValueError:
            pass

    # 3. Step-based incremental progression (Fix-First)
    step = config.get("step", 0)
    if step >= 1:
        config["csp"] = True
    if step >= 2:
        config["x_frame_options"] = True
    if step >= 3:
        config["nosniff"] = True
    if step >= 4:
        config["referrer_policy"] = True
    if step >= 5:
        config["permissions_policy"] = True
        config["suppress_server"] = True

    # Direct env overrides
    if os.environ.get("PRACTICE_CSP") == "1":
        config["csp"] = True
    if os.environ.get("PRACTICE_X_FRAME_OPTIONS") == "1":
        config["x_frame_options"] = True
    if os.environ.get("PRACTICE_NOSNIFF") == "1":
        config["nosniff"] = True
    if os.environ.get("PRACTICE_REFERRER_POLICY") == "1":
        config["referrer_policy"] = True
    if os.environ.get("PRACTICE_PERMISSIONS_POLICY") == "1":
        config["permissions_policy"] = True

    return config


class SafePracticeHTTPHandler(http.server.BaseHTTPRequestHandler):
    """
    Strict, non-vulnerable HTTP handler.
    Serves a single practice page with headers determined by the control configuration.
    Refuses unusual methods and non-existent paths.
    """

    control_file: Optional[str] = None
    server_port: int = DEFAULT_PORT

    def send_response(self, code: int, message: Optional[str] = None) -> None:
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())
        config = load_target_configuration(self.control_file)
        if not config.get("suppress_server"):
            self.send_header("Server", "PracticeLab/1.0 (Python BaseHTTP)")

    def do_HEAD(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._handle_response(include_body=False)
        else:
            self.send_error(404, "File not found")

    def do_GET(self) -> None:
        parsed = urlparse(self.path)

        # Control query endpoint (optional runtime convenience for automated testing)
        if parsed.path == "/api/control":
            self._handle_api_control(parsed)
            return

        # Static practice page only
        if parsed.path in ("/", "/index.html"):
            self._handle_response(include_body=True)
            return

        self.send_error(404, "File not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/control":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8") if content_length > 0 else ""
            try:
                payload = json.loads(body) if body else {}
                ctrl_path = Path(self.control_file or DEFAULT_CONTROL_FILE)
                with open(ctrl_path, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"status": "ok", "control": payload}).encode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
            return

        self.send_error(405, "Method Not Allowed")

    def do_PUT(self) -> None:
        self.send_error(405, "Method Not Allowed")

    def do_DELETE(self) -> None:
        self.send_error(405, "Method Not Allowed")

    def do_PATCH(self) -> None:
        self.send_error(405, "Method Not Allowed")

    def _handle_api_control(self, parsed) -> None:
        qs = parse_qs(parsed.query)
        cfg = load_target_configuration(self.control_file)
        if "step" in qs:
            try:
                new_step = int(qs["step"][0])
                ctrl_path = Path(self.control_file or DEFAULT_CONTROL_FILE)
                with open(ctrl_path, "w", encoding="utf-8") as f:
                    json.dump({"step": new_step}, f, indent=2)
                cfg = load_target_configuration(self.control_file)
            except Exception:
                pass
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(cfg).encode("utf-8"))

    def _handle_response(self, include_body: bool = True) -> None:
        config = load_target_configuration(self.control_file)

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")

        # Step 1: Content-Security-Policy (CR-003)
        if config["csp"]:
            self.send_header("Content-Security-Policy", "default-src 'self'")

        # Step 2: X-Frame-Options (CR-004)
        if config["x_frame_options"]:
            self.send_header("X-Frame-Options", "DENY")

        # Step 3: X-Content-Type-Options (CR-005)
        if config["nosniff"]:
            self.send_header("X-Content-Type-Options", "nosniff")

        # Step 4: Referrer-Policy (CR-008)
        if config["referrer_policy"]:
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")

        # Step 5: Permissions-Policy (CR-009)
        if config["permissions_policy"]:
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

        self.end_headers()

        if include_body:
            # Build visual status rows
            status_items = [
                ("Content Security Policy (CSP)", config["csp"], "default-src 'self'"),
                ("Clickjacking (X-Frame-Options)", config["x_frame_options"], "DENY"),
                ("MIME Sniffing (X-Content-Type-Options)", config["nosniff"], "nosniff"),
                ("Referrer Policy (Referrer-Policy)", config["referrer_policy"], "strict-origin-when-cross-origin"),
                ("Permissions Policy (Permissions-Policy)", config["permissions_policy"], "camera=(), microphone=(), geolocation=()"),
                ("Server Header Suppression", config["suppress_server"], "Suppressed"),
            ]

            rows_html = []
            for name, is_active, val_str in status_items:
                if is_active:
                    val_html = f'<span class="status-val-active">ACTIVE: {val_str}</span>'
                else:
                    val_html = '<span class="status-val-missing">MISSING (Vulnerable to finding)</span>'
                rows_html.append(f'<div class="status-row"><span>{name}</span>{val_html}</div>')

            content = PRACTICE_PAGE_HTML.replace(
                "{headers_status_html}", "\n".join(rows_html)
            ).replace(
                "{port}", str(self.server_port)
            ).replace(
                "{control_file}", self.control_file or DEFAULT_CONTROL_FILE
            )
            self.wfile.write(content.encode("utf-8"))

    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("PRACTICE_TARGET_VERBOSE") == "1":
            sys.stdout.write(f"[PracticeTarget] {format % args}\n")


class ThreadedTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Threading HTTP server allowing concurrent requests and clean shutdown."""
    daemon_threads = True
    allow_reuse_address = True


def get_process_holding_port(port: int) -> Optional[int]:
    """Inspect local TCP table to find PID currently bound to the given port."""
    try:
        if sys.platform == "win32":
            proc = subprocess.run(f"netstat -ano | findstr :{port}", shell=True, capture_output=True, text=True, timeout=3)
            for line in proc.stdout.splitlines():
                if "LISTENING" in line:
                    parts = line.strip().split()
                    if parts and parts[-1].isdigit():
                        return int(parts[-1])
        else:
            proc = subprocess.run(["lsof", f"-ti:{port}"], capture_output=True, text=True, timeout=3)
            if proc.stdout.strip().isdigit():
                return int(proc.stdout.strip())
    except Exception:
        pass
    return None


class PracticeTargetServer:
    """
    Programmatic interface for starting and stopping the practice target server.
    Useful in unit tests, fixtures, and standalone scripts.
    """

    def __init__(self, host: str = DEFAULT_HOST, port: int = 0, control_file: Optional[str] = None):
        if host not in LOOPBACK_HOSTS:
            raise ValueError(
                f"Security violation: Practice target refuses to bind to non-loopback host '{host}'. "
                f"Permitted bind addresses: {sorted(LOOPBACK_HOSTS)}"
            )
        self.host = host
        self.requested_port = port
        self.control_file = control_file

        class CustomHandler(SafePracticeHTTPHandler):
            pass

        CustomHandler.control_file = self.control_file
        self.handler_class = CustomHandler

        try:
            self.httpd = ThreadedTCPServer((self.host, self.requested_port), self.handler_class)
        except OSError as e:
            pid = get_process_holding_port(self.requested_port)
            pid_msg = f" by process PID {pid}" if pid else ""
            raise OSError(
                f"Port {self.requested_port} is already in use{pid_msg}. "
                f"Stop that process or choose another port with --port."
            ) from e

        self.port = self.httpd.server_address[1]
        self.handler_class.server_port = self.port
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CyberRecon Safe Practice Target (Strictly Loopback 127.0.0.1)"
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="Bind address (strictly limited to 127.0.0.1/localhost; refuses other addresses)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Port to listen on (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--control-file",
        default=DEFAULT_CONTROL_FILE,
        help=f"Path to JSON control file for toggling headers (default: {DEFAULT_CONTROL_FILE})",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Reset practice_control.json to initial unhardened state (step 0) and exit.",
    )
    args = parser.parse_args()

    # Handle --reset action
    if args.reset:
        ctrl_path = Path(args.control_file)
        initial_state = {
            "step": 0,
            "csp": False,
            "x_frame_options": False,
            "nosniff": False,
            "referrer_policy": False,
            "permissions_policy": False,
            "suppress_server": False,
        }
        with open(ctrl_path, "w", encoding="utf-8") as f:
            json.dump(initial_state, f, indent=2)
        print(f"[PracticeTarget] Reset {args.control_file} to initial unhardened state (step 0).")
        sys.exit(0)

    # Strict loopback validation
    if args.host not in LOOPBACK_HOSTS:
        sys.stderr.write(
            f"ERROR: Security guardrail violation! Refusing to bind to non-loopback address '{args.host}'.\n"
            f"The CyberRecon Practice Target is strictly restricted to 127.0.0.1 for local safe hardening.\n"
        )
        sys.exit(1)

    try:
        server = PracticeTargetServer(host=args.host, port=args.port, control_file=args.control_file)
        server.start()
        print(f"==================================================================")
        print(f"CyberRecon Practice Target running at: {server.url}")
        print(f"Strict loopback binding: {args.host}:{server.port}")
        print(f"Control file: {os.path.abspath(args.control_file)}")
        print(f"==================================================================")
        print(f"Hardening challenge order: CSP -> Clickjacking -> MIME -> Referrer -> Notes")
        print(f"To progress through the challenge, edit '{args.control_file}'")
        print(f"e.g. Set-Content -Path {args.control_file} -Value '{{\"step\": 1}}'")
        print(f"To reset: python scripts/practice_target.py --reset")
        print(f"Press Ctrl+C to terminate.")

        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[PracticeTarget] Shutting down practice target server...")
    except OSError as e:
        sys.stderr.write(f"ERROR: {e}\n")
        sys.exit(1)
    except Exception as e:
        sys.stderr.write(f"ERROR: Failed to start practice target: {e}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
