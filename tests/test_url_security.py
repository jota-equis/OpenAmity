import asyncio
import http.server
import json
import os
import socket
import threading
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from core.browser_manager import BrowserManager
from core.url_security import (
    URLSecurityError,
    is_public_ip,
    safe_fetch_url,
    validate_public_url,
)
from tools.media_tool import MediaSkill
from tools.web_search_tool import WebSearchSkill


def _fake_addrinfo(ip: str, port: int = 80):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
    return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]


class DummyOrchestrator:
    def __init__(self, agent_id="ssrf_test_agent", settings_manager=None):
        self.agent_id = agent_id
        self.agent_name = "TestAgent"
        self.settings_manager = settings_manager


# ---------------------------------------------------------------------------
# validate_public_url / is_public_ip unit tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/secret",
        "http://127.0.0.1:8080/internal",
        "https://127.0.0.2/",
        "http://[::1]/",
        "http://[::1]:8000/admin",
        "http://[::ffff:127.0.0.1]/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0/",
        "http://224.0.0.1/",
        "file:///etc/passwd",
        "FILE:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "ftp://93.184.216.34/pub/file",
        "javascript:alert(1)",
        "about:blank",
        "",
        "   ",
        "http://93.184.216.34/\r\nX-Injected: 1",
    ],
)
def test_validate_public_url_blocks_unsafe_targets(blocked_url):
    with pytest.raises(URLSecurityError):
        validate_public_url(blocked_url)


def test_validate_public_url_blocks_localhost_dns():
    with patch("socket.getaddrinfo", return_value=_fake_addrinfo("127.0.0.1", 80)):
        with pytest.raises(URLSecurityError):
            validate_public_url("http://localhost/admin")


def test_validate_public_url_blocks_mixed_public_and_private_dns():
    mixed = _fake_addrinfo("93.184.216.34", 443) + _fake_addrinfo("10.0.0.5", 443)
    with patch("socket.getaddrinfo", return_value=mixed):
        with pytest.raises(URLSecurityError):
            validate_public_url("https://dual-homed.example.com/")


def test_validate_public_url_allows_public_ipv4_and_ipv6():
    assert validate_public_url("https://93.184.216.34/image.png") == ["93.184.216.34"]
    assert validate_public_url("https://[2606:2800:220:1:248:1893:25c8:1946]/") == [
        "2606:2800:220:1:248:1893:25c8:1946"
    ]
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("::1") is False
    assert is_public_ip("169.254.169.254") is False


def test_validate_public_url_allows_public_hostname():
    with patch("socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34", 443)):
        ips = validate_public_url("https://example.com/article")
        assert ips == ["93.184.216.34"]


# ---------------------------------------------------------------------------
# safe_fetch_url redirect, size limit, and content-type tests
# ---------------------------------------------------------------------------

def test_safe_fetch_url_blocks_redirect_to_loopback():
    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    redirect_resp.headers = {"Location": "http://127.0.0.1:9999/secret"}
    redirect_resp.raw = None

    with patch("socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34", 443)), \
         patch("requests.get", return_value=redirect_resp) as mock_get:
        with pytest.raises(URLSecurityError, match="non-public"):
            safe_fetch_url("https://example.com/redirect-me")

        # Only the first public request should have been made; loopback target must never be requested.
        assert mock_get.call_count == 1
        assert mock_get.call_args.kwargs["allow_redirects"] is False


def test_safe_fetch_url_follows_valid_public_redirect():
    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    redirect_resp.headers = {"Location": "https://cdn.example.com/pic.png"}
    redirect_resp.raw = None

    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.headers = {"Content-Type": "image/png; charset=binary", "Content-Length": "4"}
    ok_resp.iter_content.return_value = [b"\x89PNG"]
    ok_resp.raw = None

    with patch("socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34", 443)), \
         patch("requests.get", side_effect=[redirect_resp, ok_resp]) as mock_get:
        res = safe_fetch_url(
            "https://example.com/pic",
            allowed_content_type_prefixes=("image/",),
        )
        assert mock_get.call_count == 2
        assert res.url == "https://cdn.example.com/pic.png"
        assert res.content == b"\x89PNG"
        assert res.content_type == "image/png"


def test_safe_fetch_url_enforces_max_redirects():
    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    redirect_resp.headers = {"Location": "https://example.com/loop"}
    redirect_resp.raw = None

    with patch("socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34", 443)), \
         patch("requests.get", return_value=redirect_resp):
        with pytest.raises(URLSecurityError, match="redirect limit"):
            safe_fetch_url("https://example.com/loop", max_redirects=2)


def test_safe_fetch_url_enforces_max_bytes_streaming():
    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.headers = {"Content-Type": "image/jpeg"}
    ok_resp.iter_content.return_value = [b"a" * 600, b"b" * 600]
    ok_resp.raw = None

    with patch("socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34", 443)), \
         patch("requests.get", return_value=ok_resp):
        with pytest.raises(URLSecurityError, match="exceeded maximum"):
            safe_fetch_url("https://example.com/huge.jpg", max_bytes=1000)


def test_safe_fetch_url_rejects_non_image_content_type():
    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.headers = {"Content-Type": "text/html; charset=utf-8"}
    ok_resp.iter_content.return_value = [b"<html>not an image</html>"]
    ok_resp.raw = None

    with patch("socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34", 443)), \
         patch("requests.get", return_value=ok_resp):
        with pytest.raises(URLSecurityError, match="Disallowed Content-Type"):
            safe_fetch_url(
                "https://example.com/page.html",
                allowed_content_type_prefixes=("image/",),
            )


# ---------------------------------------------------------------------------
# WebSearchSkill regression tests (including live loopback server proof)
# ---------------------------------------------------------------------------

def test_web_search_download_image_blocks_loopback_server_zero_requests(tmp_path):
    received_paths = []

    class MarkerHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            received_paths.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.end_headers()
            self.wfile.write(b"INTERNAL_CANARY_SECRET")

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MarkerHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with patch("tools.web_search_tool.paths.get_base_dir_for", return_value=str(tmp_path)):
            tool = WebSearchSkill(orchestrator=DummyOrchestrator())
            target_url = f"http://127.0.0.1:{port}/internal-canary.txt"
            result = tool.execute("download_image", url=target_url)

            assert isinstance(result, str)
            assert "Failed to download image" in result
            assert received_paths == []
            assert os.listdir(tool.cache_dir) == []
    finally:
        server.shutdown()
        server.server_close()


def test_web_search_download_image_rejects_non_image_response(tmp_path):
    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.headers = {"Content-Type": "text/plain"}
    ok_resp.iter_content.return_value = [b"plain text"]
    ok_resp.raw = None

    with patch("tools.web_search_tool.paths.get_base_dir_for", return_value=str(tmp_path)), \
         patch("socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34", 443)), \
         patch("requests.get", return_value=ok_resp):
        tool = WebSearchSkill(orchestrator=DummyOrchestrator())
        result = tool.execute("download_image", url="https://example.com/not-image.txt")
        assert isinstance(result, str)
        assert "Failed to download image" in result
        assert os.listdir(tool.cache_dir) == []


def test_web_search_view_page_blocks_private_and_file_urls(tmp_path):
    with patch("tools.web_search_tool.paths.get_base_dir_for", return_value=str(tmp_path)), \
         patch("requests.get") as mock_get:
        tool = WebSearchSkill(orchestrator=DummyOrchestrator())

        for bad_url in ("http://127.0.0.1/secret", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"):
            res = tool.execute("view_page", url=bad_url)
            assert isinstance(res, str)
            assert "Failed to fetch page" in res

        mock_get.assert_not_called()


# ---------------------------------------------------------------------------
# BrowserManager regression tests
# ---------------------------------------------------------------------------

def test_browser_manager_blocks_unsafe_schemes_and_private_ips_by_default():
    mgr = BrowserManager(orchestrator=DummyOrchestrator())
    mgr._ensure_browser_async = AsyncMock()
    mgr._active_page = MagicMock()
    mgr._active_page.goto = AsyncMock()

    blocked_urls = [
        "file:///etc/passwd",
        "data:text/html,<h1>hi</h1>",
        "about:blank",
        "javascript:alert(1)",
        "http://127.0.0.1:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
    ]
    for url in blocked_urls:
        res = asyncio.run(mgr._navigate_async(url))
        assert isinstance(res, dict)
        assert "error" in res
        assert "blocked" in res["error"].lower()

    mgr._ensure_browser_async.assert_not_called()
    mgr._active_page.goto.assert_not_called()


def test_browser_manager_allows_file_url_only_with_explicit_opt_in():
    mgr = BrowserManager(orchestrator=DummyOrchestrator(), allow_file_urls=True)
    mgr._ensure_browser_async = AsyncMock()
    mgr._active_page = MagicMock()
    mgr._active_page.goto = AsyncMock()
    mgr._active_page.evaluate = AsyncMock()
    mgr._extract_pruned_tree_async = AsyncMock(return_value=("Tree OK", []))

    res = asyncio.run(mgr._navigate_async("file:///tmp/test_fixture.html"))
    assert res == "Tree OK"
    mgr._active_page.goto.assert_awaited_once()


def test_browser_manager_allows_valid_public_url_and_bare_domain():
    mgr = BrowserManager(orchestrator=DummyOrchestrator())
    mgr._ensure_browser_async = AsyncMock()
    mgr._active_page = MagicMock()
    mgr._active_page.goto = AsyncMock()
    mgr._active_page.evaluate = AsyncMock()
    mgr._extract_pruned_tree_async = AsyncMock(return_value=("Example Tree", []))

    with patch("socket.getaddrinfo", return_value=_fake_addrinfo("93.184.216.34", 443)):
        res = asyncio.run(mgr._navigate_async("example.com"))
        assert res == "Example Tree"
        called_url = mgr._active_page.goto.call_args.args[0]
        assert called_url == "https://example.com"


# ---------------------------------------------------------------------------
# MediaSkill OpenRouter image URL regression tests
# ---------------------------------------------------------------------------

def test_media_skill_openrouter_blocks_file_and_loopback_image_urls(tmp_path):
    mock_sm = MagicMock()
    stored_env = {"OPENROUTER_IMAGE_API_KEY": "test-key"}
    stored_settings = {
        "core.low-token-mode": False,
        "core.media.image-provider": "openrouter",
        "core.media.openrouter.model": "bytedance-seed/seedream-4.5",
    }
    mock_sm.get_env.side_effect = lambda k, d="": stored_env.get(k, d)
    mock_sm.get.side_effect = lambda k, d=None: stored_settings.get(k, d)

    tool = MediaSkill(orchestrator=DummyOrchestrator(settings_manager=mock_sm))

    for bad_img_url in ("file:///etc/passwd", "http://127.0.0.1:8080/internal.png"):
        api_resp_json = json.dumps({"data": [{"url": bad_img_url}]}).encode("utf-8")
        mock_api_resp = MagicMock()
        mock_api_resp.read.return_value = api_resp_json
        mock_api_resp.__enter__.return_value = mock_api_resp
        mock_api_resp.__exit__.return_value = None

        with patch("tools.media_tool.get_generated_media_dir", return_value=str(tmp_path)), \
             patch("urllib.request.urlopen", return_value=mock_api_resp), \
             patch("requests.get") as mock_get:
            res = tool.execute("generate", prompt="test prompt")
            assert "Error generating image with OpenRouter" in res["result"]
            mock_get.assert_not_called()
