import pytest

from wsscan.client import HttpClient, OffHostRequestError, RequestLimitReached
from wsscan.safety import UnsafeTargetError, ensure_safe_target


def test_safety_allows_loopback_and_private():
    ensure_safe_target("http://127.0.0.1:4280/")
    ensure_safe_target("http://192.168.1.20/")
    ensure_safe_target("http://localhost:3000/")


def test_safety_refuses_public_addresses():
    for url in ("http://8.8.8.8/", "http://1.1.1.1:80/", "ftp://127.0.0.1/"):
        with pytest.raises(UnsafeTargetError):
            ensure_safe_target(url)
    with pytest.raises(UnsafeTargetError):
        HttpClient("http://8.8.8.8/")


def test_client_blocks_other_hosts(testapp_url):
    client = HttpClient(testapp_url + "/")
    with pytest.raises(OffHostRequestError):
        client.get("http://127.0.0.2:1/")
    assert client.request_count == 0


def test_client_limits_requests_and_records_cookies(client_for):
    client = client_for(max_requests=2)
    client.get(f"http://{client.netloc}/")
    client.get(f"http://{client.netloc}/about")
    with pytest.raises(RequestLimitReached):
        client.get(f"http://{client.netloc}/about")
    assert any(raw.startswith("sid=") for _, raw in client.set_cookie_log)
