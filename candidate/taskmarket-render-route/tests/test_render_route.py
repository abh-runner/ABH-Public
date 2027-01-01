from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "taskmarket-reward-evidence" / "src"))

import render_post_method


class RenderTaskmarketRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), render_post_method.Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        self.keys = ("ABH_TRUSTED_VERIFIER_TOKEN", "ABH_EVIDENCE_HMAC_KEY",
                     "ABH_TASKMARKET_REWARD_VERIFIER_ENABLED")
        self.previous = {key: os.environ.get(key) for key in self.keys}
        os.environ["ABH_TRUSTED_VERIFIER_TOKEN"] = "trusted-test-token"
        os.environ["ABH_EVIDENCE_HMAC_KEY"] = "test-key-material-at-least-32-bytes-long"
        os.environ.pop("ABH_TASKMARKET_REWARD_VERIFIER_ENABLED", None)

    def tearDown(self):
        for key, value in self.previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def request(self, body, auth="Bearer trusted-test-token"):
        headers = {"Content-Type": "application/json"}
        if auth is not None:
            headers["Authorization"] = auth
        return Request(self.base + "/verify/taskmarket-reward", data=body,
                       headers=headers, method="POST")

    def test_route_disabled_by_default(self):
        body = json.dumps({"canonical_task_id": "0x" + "11" * 32}).encode()
        with self.assertRaises(HTTPError) as caught:
            urlopen(self.request(body), timeout=2)
        self.assertEqual(caught.exception.code, 503)
        self.assertEqual(json.loads(caught.exception.read())["error"],
                         "taskmarket_reward_verifier_disabled")

    def test_authenticated_request_delegates_only_canonical_task_id(self):
        os.environ["ABH_TASKMARKET_REWARD_VERIFIER_ENABLED"] = "true"
        body = json.dumps({"canonical_task_id": "0x" + "11" * 32}).encode()
        result = {"status": "VERIFIED", "read_only": True,
                  "external_actions": False, "payouts_enabled": False}
        with patch("render_post_method.handle_taskmarket_reward_http_request",
                   new=AsyncMock(return_value=(200, result))) as delegated:
            with urlopen(self.request(body), timeout=2) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(json.loads(response.read()), result)
        delegated.assert_awaited_once()
        self.assertEqual(json.loads(delegated.await_args.args[0]), {
            "canonical_task_id": "0x" + "11" * 32
        })
        self.assertIs(delegated.await_args.kwargs["api_fetcher"],
                      render_post_method.taskmarket_fetcher)
        self.assertIs(delegated.await_args.kwargs["rpc_fetcher"],
                      render_post_method.base_rpc_fetcher)

    def test_route_rejects_extra_payload_fields(self):
        os.environ["ABH_TASKMARKET_REWARD_VERIFIER_ENABLED"] = "true"
        body = json.dumps({"canonical_task_id": "0x" + "11" * 32,
                           "reward_amount": "100"}).encode()
        with self.assertRaises(HTTPError) as caught:
            urlopen(self.request(body), timeout=2)
        self.assertEqual(caught.exception.code, 400)
        self.assertEqual(json.loads(caught.exception.read())["error"],
                         "invalid_taskmarket_verification_payload")

    def test_route_bounds_request_body(self):
        with self.assertRaises(HTTPError) as caught:
            urlopen(self.request(b"x" * 4097, auth=None), timeout=2)
        self.assertEqual(caught.exception.code, 413)
        self.assertEqual(json.loads(caught.exception.read())["error"],
                         "invalid_body_size")


if __name__ == "__main__":
    unittest.main()
