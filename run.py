"""
CyberRecon local development launcher.

Use this file only for local development.

Production deployments should use:

    gunicorn wsgi:app
"""

import os
import sys
from pathlib import Path

SRC_PATH = Path(__file__).resolve().parent / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

from cyberrecon.app import create_app, get_build_stamp
from cyberrecon.scanner.target import get_lab_mode_config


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

    app.run(
        host="127.0.0.1",
        port=port,
        debug=debug_enabled,
    )