from unittest.mock import AsyncMock, MagicMock, patch
import dns.exception
import dns.resolver
import httpx
import pytest

from core.models import FindingStatus
from modules.domain_recon import (
    _fetch_subdomains,
    _query_dns_sync,
    _query_whois_sync,
    normalize_domain_target,
    scan_domain,
)


class DummyResponse:
    def __init__(self, status_code: int, payload: object = None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


@pytest.mark.parametrize(
    ("raw", "expected_domain", "expect_error"),
    [
        ("Example.COM", "example.com", False),
        ("https://sub.example.co.id:8443/path?x=1", "sub.example.co.id", False),
        ("example.com.", "example.com", False),
        ("8.8.8.8", None, True),
        ("2001:4860:4860::8888", None, True),
        ("http://192.168.1.1/admin", None, True),
        ("", None, True),
        ("not_a_valid_domain", None, True),
    ],
)
def test_normalize_domain_target(raw: str, expected_domain: str | None, expect_error: bool):
    domain, err = normalize_domain_target(raw)
    assert domain == expected_domain
    if expect_error:
        assert err is not None
    else:
        assert err is None


def test_query_dns_sync_mixed_results():
    class DummyMX:
        preference = 10
        exchange = "mail.example.com."

    class DummyTXT:
        strings = [b"v=spf1 ", b"include:_spf.example.com"]

    def fake_resolve(domain: str, rtype: str):
        if rtype == "A":
            return ["93.184.216.34"]
        if rtype == "AAAA":
            raise dns.resolver.NoAnswer()
        if rtype == "MX":
            return [DummyMX()]
        if rtype == "NS":
            raise dns.resolver.NXDOMAIN()
        if rtype == "TXT":
            return [DummyTXT()]
        raise dns.exception.DNSException("unsupported")

    with patch("modules.domain_recon.dns.resolver.Resolver") as mock_resolver_cls:
        mock_resolver_cls.return_value.resolve.side_effect = fake_resolve
        findings = _query_dns_sync("example.com")

    by_source = {f.source: f for f in findings}
    assert set(by_source.keys()) == {"DNS A", "DNS AAAA", "DNS MX", "DNS NS", "DNS TXT"}
    assert by_source["DNS A"].status == FindingStatus.FOUND
    assert by_source["DNS A"].metadata["records"] == ["93.184.216.34"]
    assert by_source["DNS AAAA"].status == FindingStatus.NOT_FOUND
    assert by_source["DNS MX"].status == FindingStatus.FOUND
    assert by_source["DNS MX"].metadata["records"] == ["10 mail.example.com"]
    assert by_source["DNS NS"].status == FindingStatus.NOT_FOUND
    assert by_source["DNS TXT"].status == FindingStatus.FOUND
    assert by_source["DNS TXT"].metadata["records"] == ["v=spf1 include:_spf.example.com"]


def test_query_whois_sync_handles_dict_and_missing():
    fake_info = {
        "domain_name": "EXAMPLE.COM",
        "registrar": ["Example Registrar Inc."],
        "creation_date": ["1995-08-14"],
        "expiration_date": "2027-08-13",
        "name_servers": ["ns1.example.com", "ns2.example.com"],
    }

    with patch("modules.domain_recon.whois.whois", return_value=fake_info):
        found = _query_whois_sync("example.com")

    assert found.status == FindingStatus.FOUND
    assert found.metadata["registrar"] == "Example Registrar Inc."
    assert found.metadata["creation_date"] == "1995-08-14"

    with patch("modules.domain_recon.whois.whois", return_value={}):
        empty = _query_whois_sync("unknown-domain.example")

    assert empty.status == FindingStatus.NOT_FOUND


@pytest.mark.asyncio
async def test_fetch_subdomains_deduplicates_and_strips_wildcards():
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(
        return_value=DummyResponse(
            status_code=200,
            payload=[
                {"name_value": "*.example.com\napi.example.com\nOTHER.COM"},
                {"name_value": "API.EXAMPLE.COM\nexample.com"},
            ],
        )
    )

    finding = await _fetch_subdomains(mock_client, "example.com")
    assert finding.status == FindingStatus.FOUND
    assert finding.metadata["subdomains"] == ["api.example.com", "example.com"]
    assert finding.metadata["total_count"] == 2


@pytest.mark.asyncio
async def test_fetch_subdomains_timeout():
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(side_effect=httpx.TimeoutException("crt.sh timeout"))

    finding = await _fetch_subdomains(mock_client, "example.com")
    assert finding.status == FindingStatus.ERROR
    assert "timeout" in (finding.summary or "").lower()


@pytest.mark.asyncio
async def test_scan_domain_rejects_ip_address():
    findings = await scan_domain("1.1.1.1")
    assert len(findings) == 1
    assert findings[0].status == FindingStatus.ERROR
    assert "ip" in (findings[0].summary or "").lower()


@pytest.mark.asyncio
async def test_scan_domain_full_flow_with_mocks():
    mock_dns_findings = [
        _query_dns_sync("example.com")[0]
        if False
        else MagicMock(source="DNS A", status=FindingStatus.FOUND)
    ]
    mock_whois_finding = MagicMock(source="WHOIS", status=FindingStatus.FOUND)
    mock_sub_finding = MagicMock(source="crt.sh", status=FindingStatus.FOUND)

    with (
        patch("modules.domain_recon._query_dns_sync", return_value=mock_dns_findings),
        patch("modules.domain_recon._query_whois_sync", return_value=mock_whois_finding),
        patch("modules.domain_recon._fetch_subdomains", new=AsyncMock(return_value=mock_sub_finding)),
    ):
        results = await scan_domain("https://example.com/")

    assert len(results) == 3
    assert results[-1].source == "crt.sh"