import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
import httpx
import pytest

from core.models import FindingStatus
from modules.ip_recon import (
    _check_single_port,
    classify_ip,
    scan_common_ports,
    scan_ip_address,
)


class DummyGeoResponse:
    def __init__(self, status_code: int, data: dict):
        self.status_code = status_code
        self._data = data

    def json(self) -> dict:
        return self._data


@pytest.mark.parametrize(
    ("raw_ip", "expected_type", "is_none"),
    [
        ("8.8.8.8", "public", False),
        ("192.168.1.1", "private", False),
        ("10.0.0.5", "private", False),
        ("127.0.0.1", "loopback", False),
        ("::1", "loopback", False),
        ("2001:4860:4860::8888", "public", False),
        ("999.999.999.999", "invalid", True),
        ("bukan-ip", "invalid", True),
    ],
)
def test_classify_ip(raw_ip: str, expected_type: str, is_none: bool):
    ip_obj, ip_type = classify_ip(raw_ip)
    assert ip_type == expected_type
    if is_none:
        assert ip_obj is None
    else:
        assert ip_obj is not None


@pytest.mark.asyncio
async def test_scan_ip_address_invalid():
    results = await scan_ip_address("300.1.1.1")
    assert len(results) == 1
    assert results[0].status == FindingStatus.ERROR


@pytest.mark.asyncio
async def test_scan_ip_address_private_skips_public_geo():
    with patch("modules.ip_recon._reverse_dns_sync", return_value=[]):
        results = await scan_ip_address("192.168.1.10", check_ports=False)

    by_source = {item.source: item for item in results}
    assert by_source["IP Classification"].status == FindingStatus.FOUND
    assert "private" in (by_source["IP Classification"].summary or "")
    assert by_source["Reverse DNS (PTR)"].status == FindingStatus.NOT_FOUND
    assert by_source["IP Geolocation & ASN"].status == FindingStatus.UNKNOWN


@pytest.mark.asyncio
async def test_scan_ip_address_public_with_mocked_geo_and_ports():
    geo_payload = {
        "status": "success",
        "city": "Mountain View",
        "regionName": "California",
        "country": "United States",
        "isp": "Google LLC",
        "as": "AS15169 Google LLC",
        "org": "Google Public DNS",
        "lat": 37.4056,
        "lon": -122.0775,
    }

    mock_client_instance = MagicMock()
    mock_client_instance.get = AsyncMock(return_value=DummyGeoResponse(200, geo_payload))

    mock_client_cls = MagicMock()
    mock_client_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client_instance)
    mock_client_cls.return_value.__aexit__ = AsyncMock(return_value=None)

    async def fake_port_scan(ip_str: str, ports=None, timeout: float = 0.8, concurrency: int = 20):
        from core.models import OSINTFinding

        return OSINTFinding(
            module="ip_recon",
            category="ip_intel",
            target=ip_str,
            source="Common Port Scan",
            status=FindingStatus.FOUND,
            summary="Port terbuka (1): 53/DNS",
            metadata={"open_ports": [{"port": 53, "service": "DNS", "state": "open"}]},
        )

    with (
        patch("modules.ip_recon._reverse_dns_sync", return_value=["dns.google"]),
        patch("modules.ip_recon.httpx.AsyncClient", new=mock_client_cls),
        patch("modules.ip_recon.scan_common_ports", new=fake_port_scan),
    ):
        results = await scan_ip_address("8.8.8.8", check_ports=True, port_timeout=0.5)

    by_source = {item.source: item for item in results}
    assert by_source["Reverse DNS (PTR)"].status == FindingStatus.FOUND
    assert "dns.google" in (by_source["Reverse DNS (PTR)"].summary or "")
    assert by_source["IP Geolocation & ASN"].status == FindingStatus.FOUND
    assert "AS15169" in (by_source["IP Geolocation & ASN"].summary or "")
    assert by_source["Common Port Scan"].status == FindingStatus.FOUND
    assert by_source["Common Port Scan"].metadata["open_ports"][0]["port"] == 53


@pytest.mark.asyncio
async def test_check_single_port_timeout_returns_none():
    semaphore = asyncio.Semaphore(2)

    async def slow_open_connection(host: str, port: int):
        await asyncio.sleep(0.2)
        return MagicMock(), MagicMock()

    with patch("modules.ip_recon.asyncio.open_connection", new=slow_open_connection):
        res = await _check_single_port("198.51.100.10", 80, semaphore, timeout=0.02)

    assert res is None


@pytest.mark.asyncio
async def test_scan_common_ports_detects_open_port():
    mock_writer = MagicMock()
    mock_writer.close = MagicMock()
    mock_writer.wait_closed = AsyncMock(return_value=None)

    async def fake_open_connection(host: str, port: int):
        if port == 443:
            return MagicMock(), mock_writer
        raise OSError("Connection refused")

    with patch("modules.ip_recon.asyncio.open_connection", new=fake_open_connection):
        finding = await scan_common_ports("198.51.100.20", ports=[80, 443], timeout=0.2)

    assert finding.status == FindingStatus.FOUND
    assert finding.metadata["open_ports"] == [{"port": 443, "service": "HTTPS", "state": "open"}]
    mock_writer.close.assert_called_once()