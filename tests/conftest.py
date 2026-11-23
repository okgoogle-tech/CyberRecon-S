import sys
from pathlib import Path

# Ensure CyberRecon-S/src and CyberRecon-S are in sys.path regardless of CWD
TESTS_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = TESTS_DIR.parent
SRC_DIR = PROJECT_ROOT / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

import cyberrecon.storage as storage

from cyberrecon.app import create_app


@pytest.fixture
def app(
    tmp_path,
    monkeypatch,
):
    """
    Create an isolated CyberRecon application.

    The real development SQLite database is never
    modified by the automated test suite.
    """

    test_database = (
        tmp_path
        / "cyberrecon_test.db"
    )

    monkeypatch.setattr(
        storage,
        "DATABASE_PATH",
        test_database,
    )

    monkeypatch.setenv(
        "CYBERRECON_SECRET_KEY",
        "cyberrecon-test-secret-key",
    )

    application = create_app(
        {
            "TESTING": True,

            "SECRET_KEY":
                "cyberrecon-test-secret-key",

            # Existing application tests focus on
            # their own behavior. CSRF has its own
            # dedicated suite.
            "CSRF_PROTECTION_ENABLED":
                False,
        }
    )

    yield application


@pytest.fixture
def client(app):

    return app.test_client()


@pytest.fixture
def register_user():

    def _register(
        client,
        username="testuser",
        email="test@example.com",
        password="Testpass123",
    ):

        return client.post(
            "/register",
            data={
                "username":
                    username,

                "email":
                    email,

                "password":
                    password,

                "confirm_password":
                    password,
            },
            follow_redirects=False,
        )

    return _register


@pytest.fixture
def login_user():

    def _login(
        client,
        email="test@example.com",
        password="Testpass123",
    ):

        return client.post(
            "/login",
            data={
                "email":
                    email,

                "password":
                    password,
            },
            follow_redirects=False,
        )

    return _login


@pytest.fixture
def authenticated_client(
    client,
    register_user,
    login_user,
):

    register_user(
        client
    )

    login_user(
        client
    )

    return client


# ==============================================================================
# SHARED E2E BROWSER HELPERS (PLAYWRIGHT + LIVE SERVER)
# ==============================================================================

@pytest.fixture(scope="session")
def e2e_live_server():
    """
    Shared live-server fixture bound to an ephemeral port with an active readiness check.
    """
    import socket
    import threading
    import time
    import requests
    import werkzeug.serving

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    import os
    os.environ["CYBERRECON_LAB_MODE"] = "1"
    os.environ["CYBERRECON_ENV"] = "development"
    os.environ["CYBERRECON_BIND_HOST"] = "127.0.0.1"

    server_app = create_app({"TESTING": True, "CSRF_PROTECTION_ENABLED": False})
    server = werkzeug.serving.make_server("127.0.0.1", port, server_app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    ready = False
    for _ in range(50):
        try:
            r = requests.get(base_url, timeout=0.5)
            if r.status_code == 200:
                ready = True
                break
        except Exception:
            time.sleep(0.1)

    if not ready:
        raise RuntimeError(f"Shared e2e server failed to become ready at {base_url}")

    try:
        yield base_url
    finally:
        server.shutdown()


@pytest.fixture(scope="session")
def e2e_playwright():
    """Playwright driver session fixture."""
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        yield p


@pytest.fixture(scope="session")
def e2e_browser(e2e_playwright):
    """Chromium browser launch config with full sandbox and container compatibility flags."""
    browser = e2e_playwright.chromium.launch(
        headless=True,
        args=[
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
        ],
    )
    yield browser
    browser.close()
