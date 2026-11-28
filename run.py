"""
CyberRecon local development launcher.

Use this file only for local development.

Production deployments should use:

    gunicorn wsgi:app
"""

import os
import sys
import socket
import subprocess
from pathlib import Path

SRC_PATH = Path(__file__).resolve().parent / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from cyberrecon.app import create_app, get_build_stamp
from cyberrecon.scanner.target import get_lab_mode_config


def find_listening_pid(port):
    """Attempt to identify the process ID currently bound to the target port."""
    try:
        if sys.platform == "win32":
            out = subprocess.check_output("netstat -ano -p tcp", shell=True, text=True, stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 5 and parts[0].upper() == "TCP":
                    local_addr = parts[1]
                    if local_addr.endswith(f":{port}") and parts[3].upper() in ("LISTENING", "LISTEN"):
                        return parts[4]
        else:
            out = subprocess.check_output(["lsof", "-i", f":{port}", "-t"], text=True, stderr=subprocess.DEVNULL)
            pids = out.strip().splitlines()
            if pids:
                return pids[0]
    except Exception:
        pass
    return None


def verify_port_free(host, port):
    """Detect if port is already in use and exit with clear PID message if occupied."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        sock.close()
    except OSError:
        pid = find_listening_pid(port)
        pid_desc = f"by PID {pid}" if pid else "(PID could not be determined)"
        print("=" * 60, file=sys.stderr)
        print(f"  [ERROR] Port {port} is already in use {pid_desc} on {host}.", file=sys.stderr)
        print("  Please terminate the running process or choose a different port via CYBERRECON_PORT.", file=sys.stderr)
        print("=" * 60, file=sys.stderr)
        sys.exit(1)


app = create_app()


if __name__ == "__main__":
    stamp = get_build_stamp()
    project_dir = Path(__file__).resolve().parent
    port = int(os.environ.get("CYBERRECON_PORT", "5001"))

    lab_cfg = get_lab_mode_config()
    print("=" * 60)
    print(f"  CYBERRECON PLATFORM v1.2 [Build: {stamp}]")
    print(f"  Project Root: {project_dir}")
    print(f"  Local URL:    http://127.0.0.1:{port}")
    if lab_cfg["enabled"]:
        print("  LOCAL LAB MODE ENABLED: private and loopback targets allowed for passive scans on this machine only.")
        al_str = ", ".join(lab_cfg["allowlist"]) if lab_cfg["allowlist"] else "none (loopback only)"
        print(f"  Lab Allowlist: {al_str}")
    else:
        print("  LOCAL LAB MODE: Disabled (public targets only)")
    print("=" * 60)

    debug_enabled = (
        os.environ.get(
            "CYBERRECON_DEBUG",
            "0",
        )
        == "1"
    )

    bind_host = os.environ.get("CYBERRECON_BIND_HOST", "127.0.0.1")
    target_host = bind_host if bind_host == "0.0.0.0" else "127.0.0.1"
    verify_port_free(target_host, port)
    if bind_host == "0.0.0.0":
        if os.environ.get("CYBERRECON_LAB_MODE") == "1":
            print("SECURITY WARNING: CYBERRECON_LAB_MODE was requested but disabled because host is 0.0.0.0. Lab mode is strictly restricted to loopback (127.0.0.1).")
        else:
            print("WARNING: CYBERRECON_BIND_HOST is set to 0.0.0.0 in non-lab mode. Binding to all interfaces exposes the local development server to the network.")
        app.run(
            host=bind_host,
            port=port,
            debug=debug_enabled,
        )
    else:
        app.run(
            host="127.0.0.1",
            port=port,
            debug=debug_enabled,
        )