import base64
import hashlib
import json
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

import pytest
import requests

from core import email_auth
from core.email_auth import (
    OAuthCallbackHandler,
    exchange_authorization_code,
    execute_desktop_oauth_flow,
)


def _get_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _MockTokenServer:
    """Local loopback mock OAuth2 token endpoint capturing POST form payloads."""

    def __init__(self):
        self.received_payloads = []
        self._server = None
        self._thread = None

    def __enter__(self):
        received = self.received_payloads

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8")
                parsed = {k: v[0] for k, v in urllib.parse.parse_qs(body).items()}
                received.append(parsed)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "access_token": "mock-access-token",
                            "refresh_token": "mock-refresh-token",
                            "expires_in": 3600,
                        }
                    ).encode("utf-8")
                )

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    @property
    def token_uri(self) -> str:
        return f"http://127.0.0.1:{self._server.server_port}/token"

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


@pytest.mark.core
def test_desktop_oauth_flow_enforces_state_pkce_and_callback_path():
    """Verify state + PKCE S256 generation, rejection of bad callbacks, and valid completion."""
    callback_port = _get_free_loopback_port()
    captured = {}
    auth_launched = threading.Event()

    def fake_open(url):
        captured["auth_url"] = url
        auth_launched.set()
        return True

    with _MockTokenServer() as token_server:
        result_holder = {}

        def run_flow():
            result_holder["result"] = execute_desktop_oauth_flow(
                client_id="test-client-id",
                client_secret="test-client-secret",
                auth_uri="https://accounts.example.test/oauth2/auth",
                token_uri=token_server.token_uri,
                port=callback_port,
                timeout_seconds=10,
            )

        with patch("core.email_auth.webbrowser.open", side_effect=fake_open):
            flow_thread = threading.Thread(target=run_flow, daemon=True)
            flow_thread.start()

            assert auth_launched.wait(timeout=5), "OAuth flow did not launch browser"
            auth_url = captured["auth_url"]
            auth_params = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)

            state = auth_params.get("state", [""])[0]
            code_challenge = auth_params.get("code_challenge", [""])[0]
            code_challenge_method = auth_params.get("code_challenge_method", [""])[0]

            assert state and len(state) >= 32
            assert code_challenge
            assert code_challenge_method == "S256"

            base_url = f"http://127.0.0.1:{callback_port}"

            # 1. Non-/callback path (e.g., /favicon.ico or wrong path with valid state) -> 404
            resp_favicon = requests.get(f"{base_url}/favicon.ico", timeout=3)
            assert resp_favicon.status_code == 404

            resp_wrong_path = requests.get(
                f"{base_url}/not-callback",
                params={"code": "marker-wrong-path-code", "state": state},
                timeout=3,
            )
            assert resp_wrong_path.status_code == 404

            # 2. Unsolicited callback without state -> 400 and never exchanged
            marker_code = "marker-unsolicited-oauth-code"
            resp_no_state = requests.get(
                f"{base_url}/callback",
                params={"code": marker_code},
                timeout=3,
            )
            assert resp_no_state.status_code == 400

            # 3. Callback with mismatched state -> 400
            resp_bad_state = requests.get(
                f"{base_url}/callback",
                params={"code": "marker-wrong-state-code", "state": "wrong-state-value"},
                timeout=3,
            )
            assert resp_bad_state.status_code == 400

            # 4. Callback with non-ASCII mismatched state -> 400 (must not raise TypeError)
            resp_non_ascii_state = requests.get(
                f"{base_url}/callback",
                params={"code": "marker-non-ascii-code", "state": "bad-\u00e9-state"},
                timeout=3,
            )
            assert resp_non_ascii_state.status_code == 400

            # 5. Unsolicited error callback with wrong state -> 400 and must NOT abort flow
            resp_bad_error = requests.get(
                f"{base_url}/callback",
                params={"error": "access_denied", "state": "wrong-state"},
                timeout=3,
            )
            assert resp_bad_error.status_code == 400

            # None of the invalid callbacks should have triggered token exchange
            assert token_server.received_payloads == []

            # 6. Legitimate callback with matching state -> 200 and completes flow
            valid_code = "legitimate-oauth-code-123"
            resp_valid = requests.get(
                f"{base_url}/callback",
                params={"code": valid_code, "state": state},
                timeout=3,
            )
            assert resp_valid.status_code == 200

            flow_thread.join(timeout=5)
            assert not flow_thread.is_alive()

        success, data = result_holder["result"]
        assert success is True
        assert data["refresh_token"] == "mock-refresh-token"

        # Verify only the legitimate code was exchanged, with a matching PKCE code_verifier
        assert len(token_server.received_payloads) == 1
        exchanged = token_server.received_payloads[0]
        assert exchanged["code"] == valid_code
        assert marker_code not in [p.get("code") for p in token_server.received_payloads]

        verifier = exchanged.get("code_verifier", "")
        assert verifier
        expected_challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
            .rstrip(b"=")
            .decode("ascii")
        )
        assert expected_challenge == code_challenge


@pytest.mark.core
def test_desktop_oauth_flow_handles_valid_state_error_callback():
    """An OAuth provider error with a valid state aborts the flow and escapes HTML."""
    callback_port = _get_free_loopback_port()
    captured = {}
    auth_launched = threading.Event()

    def fake_open(url):
        captured["auth_url"] = url
        auth_launched.set()
        return True

    result_holder = {}

    def run_flow():
        result_holder["result"] = execute_desktop_oauth_flow(
            client_id="test-client-id",
            client_secret="test-client-secret",
            auth_uri="https://accounts.example.test/oauth2/auth",
            token_uri="http://127.0.0.1:9/unused",
            port=callback_port,
            timeout_seconds=10,
        )

    with patch("core.email_auth.webbrowser.open", side_effect=fake_open):
        flow_thread = threading.Thread(target=run_flow, daemon=True)
        flow_thread.start()

        assert auth_launched.wait(timeout=5)
        state = urllib.parse.parse_qs(
            urllib.parse.urlparse(captured["auth_url"]).query
        )["state"][0]

        resp = requests.get(
            f"http://127.0.0.1:{callback_port}/callback",
            params={"error": "<script>alert(1)</script>", "state": state},
            timeout=3,
        )
        assert resp.status_code == 400
        assert "<script>" not in resp.text
        assert "&lt;script&gt;" in resp.text

        flow_thread.join(timeout=5)
        assert not flow_thread.is_alive()

    success, data = result_holder["result"]
    assert success is False
    assert "OAuth authorization denied" in data["error"]


@pytest.mark.core
def test_desktop_oauth_flow_never_binds_wildcard_interface():
    """When loopback binds fail, execute_desktop_oauth_flow must NOT fall back to 0.0.0.0."""
    attempted_hosts = []

    def fail_bind(server_address, handler_cls, expected_state):
        attempted_hosts.append(server_address[0])
        raise OSError("Address already in use")

    with patch.object(email_auth, "OAuthCallbackServer", side_effect=fail_bind):
        success, data = execute_desktop_oauth_flow(
            client_id="test-client-id",
            client_secret="test-client-secret",
            port=8080,
            timeout_seconds=2,
        )

    assert success is False
    assert "loopback" in data["error"].lower()
    assert "0.0.0.0" not in attempted_hosts
    assert attempted_hosts == ["127.0.0.1", "localhost"]


@pytest.mark.core
def test_callback_handler_has_no_shared_class_attributes():
    """OAuthCallbackHandler must store code/error on the server instance, not on the class."""
    assert not hasattr(OAuthCallbackHandler, "code")
    assert not hasattr(OAuthCallbackHandler, "error")


@pytest.mark.core
def test_desktop_oauth_flow_times_out_after_unsolicited_callback():
    """An unsolicited callback without state must not satisfy the flow; it times out cleanly."""
    callback_port = _get_free_loopback_port()
    auth_launched = threading.Event()

    def fake_open(url):
        auth_launched.set()
        return True

    with _MockTokenServer() as token_server:
        result_holder = {}

        def run_flow():
            result_holder["result"] = execute_desktop_oauth_flow(
                client_id="test-client-id",
                client_secret="test-client-secret",
                auth_uri="https://accounts.example.test/oauth2/auth",
                token_uri=token_server.token_uri,
                port=callback_port,
                timeout_seconds=1,
            )

        with patch("core.email_auth.webbrowser.open", side_effect=fake_open):
            flow_thread = threading.Thread(target=run_flow, daemon=True)
            flow_thread.start()

            assert auth_launched.wait(timeout=5)
            resp = requests.get(
                f"http://127.0.0.1:{callback_port}/callback",
                params={"code": "marker-unsolicited-oauth-code"},
                timeout=3,
            )
            assert resp.status_code == 400

            flow_thread.join(timeout=5)
            assert not flow_thread.is_alive()

        success, data = result_holder["result"]
        assert success is False
        assert "timed out" in data["error"].lower()
        assert token_server.received_payloads == []


@pytest.mark.core
def test_exchange_authorization_code_without_code_verifier_for_manual_paste():
    """Manual code paste calls exchange_authorization_code without code_verifier."""
    with _MockTokenServer() as token_server:
        success, tokens = exchange_authorization_code(
            client_id="manual-client",
            client_secret="manual-secret",
            code="http://localhost:8080/callback?code=manual-pasted-code&state=ignored",
            token_uri=token_server.token_uri,
        )

        assert success is True
        assert tokens["access_token"] == "mock-access-token"
        assert len(token_server.received_payloads) == 1
        payload = token_server.received_payloads[0]
        assert payload["code"] == "manual-pasted-code"
        assert "code_verifier" not in payload
