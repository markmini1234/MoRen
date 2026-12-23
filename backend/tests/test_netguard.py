import pytest

from app.netguard import assert_safe_endpoint


@pytest.mark.parametrize(
    "url",
    ["http://169.254.169.254/latest", "http://[fe80::1]/x", "http://0.0.0.0/", "http://10.1.2.3/mcp",
     "http://192.168.0.5/mcp", "http://[::ffff:169.254.169.254]/"],
)
def test_blocked(url):
    with pytest.raises(ValueError):
        assert_safe_endpoint(url)


def test_loopback_and_public_ip_allowed():
    assert_safe_endpoint("http://127.0.0.1:11434/v1")
    assert_safe_endpoint("https://8.8.8.8/mcp")


def test_private_opt_in(monkeypatch):
    monkeypatch.setenv("AIPENTEST_ALLOW_PRIVATE_ENDPOINTS", "1")
    assert_safe_endpoint("http://10.1.2.3/mcp")
    with pytest.raises(ValueError):
        assert_safe_endpoint("http://169.254.169.254/")
