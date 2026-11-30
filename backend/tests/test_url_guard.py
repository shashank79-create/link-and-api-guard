import pytest

from app.url_guard import UrlRejected, normalize


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/admin",
        "http://127.0.0.1",
        "http://127.1",
        "http://2130706433",           # 127.0.0.1 as a decimal integer
        "http://0x7f000001",           # hex
        "http://0177.0.0.1",           # octal
        "http://10.0.0.5",
        "http://172.16.3.4",
        "http://192.168.1.1",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[::ffff:127.0.0.1]/",  # IPv4-mapped IPv6
        "http://100.64.0.1",           # carrier-grade NAT
        "http://0.0.0.0",
        "http://router/",              # single-label name
        "http://printer.local/",
        "http://metadata.google.internal/",
        "http://app.localhost:8080/",
    ],
)
def test_private_and_local_addresses_rejected(url):
    with pytest.raises(UrlRejected) as e:
        normalize(url)
    assert e.value.code == "private_address"


@pytest.mark.parametrize("url", ["javascript:alert(1)", "file:///etc/passwd", "ftp://example.com/x", "data:text/html,hi"])
def test_non_web_schemes_rejected(url):
    with pytest.raises(UrlRejected):
        normalize(url)


def test_empty_and_control_chars_rejected():
    for bad in ["", "   ", "http://exa\nmple.com"]:
        with pytest.raises(UrlRejected):
            normalize(bad)


def test_normalization():
    u = normalize("  HTTPS://WWW.Example.COM:443/Path?q=1#frag ")
    assert u.url == "https://www.example.com/Path?q=1"
    assert u.host == "www.example.com"
    assert u.port is None
    assert len(u.url_hash) == 64


def test_scheme_added_when_missing():
    assert normalize("example.com/x").url == "http://example.com/x"


def test_public_ip_allowed():
    u = normalize("http://8.8.8.8/login")
    assert u.is_ip_host and u.host == "8.8.8.8"


def test_idn_converted_to_punycode():
    u = normalize("https://аpple.com/")  # Cyrillic 'а'
    assert u.host.startswith("xn--")


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/reset?token=abc",
        "https://shop.example.com/orders?order_id=123",
        "https://example.com/magic/abcdef",
        "https://example.com/?x=Zm9vYmFyYmF6cXV4cXV1eDEyMzQ1Njc4OQ",
        "https://user:pass@example.com/",
    ],
)
def test_token_bearing_detected(url):
    u = normalize(url)
    assert u.has_token
    assert "?" not in u.lookup_url and "pass" not in u.lookup_url


def test_plain_link_not_token_bearing():
    u = normalize("https://example.com/news/article?page=2")
    assert not u.has_token
    assert u.lookup_url == u.url
