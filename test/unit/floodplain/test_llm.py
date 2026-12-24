import json
import socketserver
import threading
import unittest
from unittest.mock import patch, MagicMock

import requests

from floodplain.llm import OpenRouterClient, LLMError
from test.unit.socks_server import SocksServer


class TestOpenRouterClient(unittest.TestCase):

    def _client(self, **kw):
        return OpenRouterClient(api_key="secret-key", model="test/model", **kw)

    def test_rejects_non_openrouter_base_url(self):
        with self.assertRaises(ValueError):
            OpenRouterClient(api_key="k", model="m", base_url="https://evil.example.com/v1")

    def test_rejects_non_https_base_url(self):
        with self.assertRaises(ValueError):
            OpenRouterClient(api_key="k", model="m", base_url="http://openrouter.ai/api/v1")

    def test_chat_sends_auth_and_returns_parsed_json(self):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "choices": [{"message": {"content": json.dumps({"results": [{"index": 0}]})}}]
        }
        with patch("floodplain.llm.requests.post", return_value=resp) as mock_post:
            out = self._client().chat("sys", "usr")

        self.assertEqual(out, {"results": [{"index": 0}]})
        _, kwargs = mock_post.call_args
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer secret-key")
        self.assertEqual(kwargs["json"]["model"], "test/model")

    def test_chat_raises_LLMError_on_non_2xx(self):
        # 4xx must fail fast: no retry, no parse fall-through. The body is VALID
        # JSON so a regression that routed 4xx into the parse path would NOT
        # raise (and this test would catch it), and call_count pins no-retry.
        resp = MagicMock()
        resp.status_code = 400
        resp.text = "bad request"
        resp.json.return_value = {"choices": [{"message": {"content": '{"results": []}'}}]}
        with patch("floodplain.llm.requests.post", return_value=resp) as mock_post:
            with self.assertRaises(LLMError):
                self._client(max_retries=2).chat("sys", "usr")
        self.assertEqual(mock_post.call_count, 1)

    def test_chat_raises_LLMError_on_non_json_content(self):
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"choices": [{"message": {"content": "not json"}}]}
        with patch("floodplain.llm.requests.post", return_value=resp):
            with self.assertRaises(LLMError):
                self._client().chat("sys", "usr")

    def test_chat_extracts_json_from_markdown_fence(self):
        # Models like openrouter/fusion may wrap JSON in a ```json fence.
        content = "```json\n{\"results\": [{\"index\": 0}]}\n```"
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"choices": [{"message": {"content": content}}]}
        with patch("floodplain.llm.requests.post", return_value=resp):
            out = self._client().chat("sys", "usr")
        self.assertEqual(out, {"results": [{"index": 0}]})

    def test_chat_extracts_json_object_from_surrounding_prose(self):
        content = "Here is the analysis:\n{\"results\": []}\nLet me know if you need more."
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"choices": [{"message": {"content": content}}]}
        with patch("floodplain.llm.requests.post", return_value=resp):
            out = self._client().chat("sys", "usr")
        self.assertEqual(out, {"results": []})

    def test_chat_error_does_not_leak_api_key(self):
        # 401 is a 4xx: fail fast (no retry, no parse fall-through). Valid JSON
        # body ensures a buggy fall-through would parse rather than raise.
        resp = MagicMock()
        resp.status_code = 401
        resp.text = "unauthorized"
        resp.json.return_value = {"choices": [{"message": {"content": '{"results": []}'}}]}
        with patch("floodplain.llm.requests.post", return_value=resp) as mock_post:
            try:
                self._client(max_retries=2).chat("sys", "usr")
                self.fail("expected LLMError")
            except LLMError as e:
                self.assertNotIn("secret-key", str(e))
        self.assertEqual(mock_post.call_count, 1)

    def test_chat_retries_on_5xx(self):
        # 5xx is retryable: initial attempt + max_retries retries, then LLMError.
        resp = MagicMock()
        resp.status_code = 503
        resp.text = "service unavailable"
        with patch("floodplain.llm.time.sleep"):
            with patch("floodplain.llm.requests.post", return_value=resp) as mock_post:
                with self.assertRaises(LLMError):
                    self._client(max_retries=2).chat("sys", "usr")
        self.assertEqual(mock_post.call_count, 3)

    def test_chat_retries_on_network_error(self):
        # Network errors are retryable: initial attempt + max_retries retries.
        with patch("floodplain.llm.time.sleep"):
            with patch("floodplain.llm.requests.post",
                       side_effect=requests.ConnectionError("boom")) as mock_post:
                with self.assertRaises(LLMError):
                    self._client(max_retries=2).chat("sys", "usr")
        self.assertEqual(mock_post.call_count, 3)


class TestOpenRouterClientProxy(unittest.TestCase):

    def setUp(self):
        self.proxy = SocksServer.start(self)
        self.received = []

        class Recorder(socketserver.BaseRequestHandler):
            def handle(handler):
                self.received.append(handler.request.recv(4096))

        self.recorder = socketserver.TCPServer(('127.0.0.1', 0), Recorder)
        threading.Thread(target=self.recorder.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(self.recorder.server_close)
        self.addCleanup(self.recorder.shutdown)

    def _chat(self, proxy):
        """Send a request, which fails because nothing behind the proxy speaks TLS.

        Args:
            proxy (str): proxy URL

        Returns:
            list: names looked up without the proxy
        """
        client = OpenRouterClient(api_key="secret-key", model="m", proxy=proxy, max_retries=0, timeout=5)
        names = []

        def lookup(host, port, *args, **kwargs):
            names.append(host)
            return [(2, 1, 6, '', (host if host == '127.0.0.1' else '192.0.2.1', port))]

        with patch("socket.getaddrinfo", side_effect=lookup), self.assertRaises(LLMError) as error:
            client.chat("sys", "usr")
        self.assertNotIn("S3CRET", str(error.exception))
        return [name for name in names if name != '127.0.0.1']

    def test_socks5_proxy_connects_and_looks_up_the_name(self):
        self.assertEqual(self._chat(self.proxy.url), [])
        self.assertEqual(self.proxy.destinations, ['openrouter.ai:443'])
        self.assertEqual(self.proxy.direct, [])

    def test_socks4_proxy_looks_up_the_name(self):
        self.assertEqual(self._chat(f'socks4://127.0.0.1:{self.recorder.server_address[1]}'), [])
        self.assertEqual(self.proxy.direct, [])
        self.assertTrue(self.received[0].endswith(b'\0openrouter.ai\0'), self.received)

    def test_http_proxy_gets_a_tunnel_request_with_login(self):
        self.assertEqual(self._chat(f'http://user:S3CRET@127.0.0.1:{self.recorder.server_address[1]}'), [])
        self.assertEqual(self.proxy.direct, [])
        self.assertTrue(self.received[0].startswith(b'CONNECT openrouter.ai:443 '), self.received)
        self.assertIn(b'Proxy-Authorization: Basic ', self.received[0])

    def test_no_proxy_variable_does_not_bypass_the_proxy(self):
        with patch.dict('os.environ', {'NO_PROXY': 'openrouter.ai', 'no_proxy': 'openrouter.ai'}):
            self._chat(self.proxy.url)
        self.assertEqual(self.proxy.destinations, ['openrouter.ai:443'])
        self.assertEqual(self.proxy.direct, [])

    def test_unreachable_proxy_is_not_bypassed(self):
        self.recorder.shutdown()
        self.recorder.server_close()
        self.assertEqual(self._chat(f'socks5h://127.0.0.1:{self.recorder.server_address[1]}'), [])
        self.assertEqual(self.proxy.direct, [])
