from unittest.mock import AsyncMock, MagicMock, patch
import httpx
import pytest

from core.models import FindingStatus
from modules.domain_recon import (
    _fetch_ip_info,
    _fetch_subdomains,
    _is_valid_domain,
    normalize_target,
    scan_domain_or_ip,
)


class DummyResponse:
    def __init__(self, status_code: int, json_data=None, text: str = ""):
        self.status_code = status_code
        self._json_data = json_data
        self.text = text

    def json(self):
        if isinstance(self._json_data, Exception):
            raise self._json_data
        return self._json_data


@pytest.mark.parametrize(
    ("raw", "expected_host", "expected_is_ip"),
    [
        ("  Example.COM  ", "example.com", False),
        ("https://sub.example.com/path?x=1", "sub.example.com", False),
        ("http://example.com:8080/test", "example.com", False),
        ("example.com.", "example.com", False),
        ("8.8.8.8", "8.8.8.8", True),
        ("2001:4860:4860::8888", "2001:4860:4860::8888", True),
    ],
)
def test_normalize_target(raw: str, expected_host: str, expected_is_ip: bool):
    host, is_ip = normalize_target(raw)
    assert host == expected_host
    assert is_ip is expected_is_ip


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("example.com", True),
        ("sub.domain-01.co.id", True),
        ("localhost", False),
        ("-invalid.com", False),
        ("invalid-.com", False),
        ("toolong" + "a" * 250 + ".com", False),
        ("", False),
    ],
)
def test_is_valid_domain(domain: str, expected: bool):
    assert _is_valid_domain(domain) is expected


@pytest.mark.asyncio
async def test_fetch_subdomains_deduplicates_and_strips_wildcard():
    mock_payload = [
        {"name_value": "*.example.com\napi.example.com\nEXAMPLE.COM"},
        {"name_value": "dev.example.com\nunrelated.org"},
    ]
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(return_value=DummyResponse(200, json_data=mock_payload))

    finding = await _fetch_subdomains(mock_client, "example.com")

    assert finding.status == FindingStatus.FOUND
    assert finding.source == "crt.sh"
    assert finding.metadata["total_count"] == 3
    assert finding.metadata["subdomains"] == [
        "api.example.com",
        "dev.example.com",
        "example.com",
    ]


@pytest.mark.asyncio
async def test_fetch_subdomains_handles_timeout():
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(side_effect=httpx.TimeoutException("timed out"))

    finding = await _fetch_subdomains(mock_client, "example.com")

    assert finding.status == FindingStatus.ERROR
    assert "Timeout" in (finding.summary or "")


@pytest.mark.asyncio
async def test_fetch_ip_info_success():
    mock_payload = {
        "status": "success",
        "city": "Surabaya",
        "country": "Indonesia",
        "isp": "PT Telkom Indonesia",
        "as": "AS7713 PT Telekomunikasi Indonesia",
        "lat": -7.2575,
        "lon": 112.7521,
    }
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(return_value=DummyResponse(200, json_data=mock_payload))

    finding = await _fetch_ip_info(mock_client, "example.com", "203.0.113.10")

    assert finding.status == FindingStatus.FOUND
    assert "Surabaya, Indonesia" in (finding.summary or "")
    assert finding.metadata["ip"] == "203.0.113.10"


@pytest.mark.asyncio
async def test_scan_domain_or_ip_invalid_input():
    findings = await scan_domain_or_ip("bukan_domain_valid")

    assert len(findings) == 1
    assert findings[0].status == FindingStatus.ERROR
    assert findings[0].source == "Input Validator"


@pytest.mark.asyncio
async def test_scan_domain_or_ip_full_domain_flow():
    whois_mock_data = {
        "registrar": "Example Registrar Inc.",
        "creation_date": "2000-01-01",
        "expiration_date": "2028-01-01",
        "name_servers": ["ns1.example.com"],
        "org": "Example Org",
        "country": "ID",
    }
    dns_mock_data = {
        "A": ["93.184.216.34"],
        "NS": ["ns1.example.com"],
    }

    async def fake_to_thread(func, *args, **kwargs):
        if func.__name__ == "_lookup_whois":
            return whois_mock_data
        if func.__name__ == "_query_dns_records":
            return dns_mock_data
        raise AssertionError(f"Fungsi tidak terduga: {func.__name__}")

    async def fake_get(url: str, *args, **kwargs):
        if "crt.sh" in url:
            return DummyResponse(200, json_data=[{"name_value": "mail.example.com"}])
        if "ip-api.com" in url:
            return DummyResponse(
                200,
                json_data={
                    "status": "success",
                    "city": "Los Angeles",
                    "country": "United States",
                    "isp": "Edgecast",
                    "as": "AS15133 Edgecast Inc.",
                },
            )
        raise AssertionError(f"URL tidak terduga: {url}")

    with (
        patch("modules.domain_recon.asyncio.to_thread", side_effect=fake_to_thread),
        patch("modules.domain_recon.httpx.AsyncClient") as mock_client_cls,
    ):
        mock_instance = mock_client_cls.return_value.__aenter__.return_value
        mock_instance.get = AsyncMock(side_effect=fake_get)

        findings = await scan_domain_or_ip("https://example.com")

    sources = [f.source for f in findings]
    assert sources == ["WHOIS", "DNS Resolver", "crt.sh", "IP Geolocation"]
    assert all(f.status == FindingStatus.FOUND for f in findings)