from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.security import LocalGuardMiddleware


def _client() -> TestClient:
    app = FastAPI()
    app.add_middleware(LocalGuardMiddleware)

    @app.get("/x")
    def get_x():
        return {"ok": True}

    @app.post("/x")
    def post_x():
        return {"ok": True}

    return TestClient(app, base_url="http://127.0.0.1:8000")


def test_local_host_allowed():
    assert _client().get("/x").status_code == 200


def test_rebinding_host_rejected():
    assert _client().get("/x", headers={"Host": "evil.example"}).status_code == 403


def test_cross_site_write_rejected():
    assert _client().post("/x", headers={"Origin": "https://evil.example"}).status_code == 403


def test_same_origin_and_dev_origin_write_allowed():
    client = _client()
    assert client.post("/x", headers={"Origin": "http://127.0.0.1:8000"}).status_code == 200
    assert client.post("/x", headers={"Origin": "http://localhost:5173"}).status_code == 200
    assert client.post("/x").status_code == 200


def test_api_requires_token():
    from app import security

    token = security.get_api_token()
    app = FastAPI()
    app.add_middleware(LocalGuardMiddleware)

    @app.get("/api/x")
    def x():
        return {"ok": True}

    @app.get("/api/health")
    def health():
        return {"ok": True}

    client = TestClient(app, base_url="http://127.0.0.1:8000")
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/x").status_code == 401
    assert client.get("/api/x", headers={"X-AIPentest-Token": "bad"}).status_code == 401
    assert client.get("/api/x", headers={"X-AIPentest-Token": token}).status_code == 200
    assert client.get("/api/x", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert client.get("/api/x", cookies={"aipentest_token": token}).status_code == 200
