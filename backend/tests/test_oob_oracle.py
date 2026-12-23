import asyncio
from types import SimpleNamespace

import httpx

from app.agent.oob_oracle import OOBOracle, verify_oob_ssrf


def test_oob_listener_records_callback():
    oracle = OOBOracle().start()
    try:
        token, url = oracle.mint()
        assert not oracle.poll(token)
        httpx.get(url, timeout=3.0)
        hits = oracle.poll(token)
        assert hits and "/oob/" in hits[0]["path"]
    finally:
        oracle.stop()


class _SimulatedTarget:
    """模拟目标服务端：收到含 OOB url 的请求时会主动回连该 url（触发 SSRF）。"""

    def __init__(self):
        self.calls = []

    async def request(self, method, url, params=None, json=None, **kw):
        self.calls.append((method, url, json))
        target = None
        if isinstance(json, dict):
            for v in json.values():
                if isinstance(v, str) and "/oob/" in v:
                    target = v
        if target:
            async with httpx.AsyncClient(timeout=3.0) as c:
                await c.get(target)
        return SimpleNamespace(status_code=200, text="ok")


def test_oob_ssrf_confirms_on_callback():
    oracle = OOBOracle().start()
    try:
        client = _SimulatedTarget()
        matches = [{"method": "POST", "url": "http://t/api/fetch", "request_body": '{"url":"http://example.com"}'}]
        v = asyncio.run(verify_oob_ssrf(client, matches, oracle=oracle, wait_seconds=1.0))
        assert v and v["status"] == "verified" and v["cwe"] == "CWE-918"
    finally:
        oracle.stop()


def test_oob_ssrf_no_callback_no_confirm():
    oracle = OOBOracle().start()
    try:
        class NoCallback:
            async def request(self, method, url, params=None, json=None, **kw):
                return SimpleNamespace(status_code=200, text="ok")

        matches = [{"method": "POST", "url": "http://t/api/fetch", "request_body": '{"url":"http://example.com"}'}]
        v = asyncio.run(verify_oob_ssrf(NoCallback(), matches, oracle=oracle, wait_seconds=0.5))
        assert v is None
    finally:
        oracle.stop()
