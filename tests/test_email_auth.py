from http.server import HTTPServer
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest

from core.email_auth import OAuthCallbackHandler

pytestmark = [pytest.mark.core]


@pytest.fixture(autouse=True)
def reset_oauth_callback_state():
    OAuthCallbackHandler.code = None
    OAuthCallbackHandler.error = None
    yield
    OAuthCallbackHandler.code = None
    OAuthCallbackHandler.error = None


def _send_single_request(path_and_query: str):
    server = HTTPServer(("127.0.0.1", 0), OAuthCallbackHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}{path_and_query}"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        headers = dict(exc.headers.items())
        return exc.code, headers, body
    finally:
        thread.join(timeout=5)
        server.server_close()


def test_callback_error_escapes_html_and_sets_security_headers():
    raw_error = "<script>alert(\"xss\" & 'test')</script>"
    query = urllib.parse.urlencode({"error": raw_error})
    status, headers, body = _send_single_request(f"/callback?{query}")

    assert status == 400
    assert OAuthCallbackHandler.error == raw_error
    assert OAuthCallbackHandler.code is None
    assert raw_error not in body
    assert "<script>" not in body
    assert "&lt;script&gt;alert(&quot;xss&quot; &amp; &#x27;test&#x27;)&lt;/script&gt;" in body
    assert headers.get("Content-Type") == "text/html; charset=utf-8"
    assert headers.get("Content-Security-Policy") == "default-src 'none'; style-src 'unsafe-inline'"
    assert headers.get("X-Content-Type-Options") == "nosniff"


def test_callback_empty_error_returns_400_safely():
    status, headers, body = _send_single_request("/callback?error=")

    assert status == 400
    assert OAuthCallbackHandler.error == ""
    assert "<p>Error: </p>" in body
    assert headers.get("Content-Security-Policy") == "default-src 'none'; style-src 'unsafe-inline'"
    assert headers.get("X-Content-Type-Options") == "nosniff"


def test_callback_repeated_error_parameters_escape_safely():
    status, _, body = _send_single_request(
        "/callback?error="
        + urllib.parse.quote("<b>first</b>")
        + "&error="
        + urllib.parse.quote("<i>second</i>")
    )

    assert status == 400
    assert OAuthCallbackHandler.error == "<b>first</b>"
    assert "<b>first</b>" not in body
    assert "&lt;b&gt;first&lt;/b&gt;" in body
    assert "<i>second</i>" not in body


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/other?error=%3Cb%3Exss%3C%2Fb%3E",
        "/other?code=abc123",
        "/callback/extra?code=abc123",
        "/callback",
        "/callback?code=",
    ],
)
def test_unexpected_paths_and_missing_params_return_404(path):
    status, _, _ = _send_single_request(path)

    assert status == 404
    assert OAuthCallbackHandler.code is None
    assert OAuthCallbackHandler.error is None


def test_callback_valid_code_returns_200_with_security_headers():
    status, headers, body = _send_single_request("/callback?code=valid-auth-code-123")

    assert status == 200
    assert OAuthCallbackHandler.code == "valid-auth-code-123"
    assert OAuthCallbackHandler.error is None
    assert "Authentication Successful!" in body
    assert headers.get("Content-Type") == "text/html; charset=utf-8"
    assert headers.get("Content-Security-Policy") == "default-src 'none'; style-src 'unsafe-inline'"
    assert headers.get("X-Content-Type-Options") == "nosniff"
