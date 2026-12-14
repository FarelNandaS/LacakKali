from unittest.mock import AsyncMock, MagicMock, patch
import httpx
import pytest

from core.models import FindingStatus
from modules.email_intel import (
    _check_breaches,
    _check_gravatar,
    _extract_breach_names,
    is_valid_email_syntax,
    normalize_email,
    scan_email,
)


class DummyResponse:
    def __init__(self, status_code: int, json_data=None, text: str = ""):
        self.status_code = status_code
        self._json_data = json_data
        self.text = text

    def json(self):
        return self._json_data


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  User.Name@Example.COM  ", "user.name@example.com"),
        ("ADMIN@DOMAIN.ID", "admin@domain.id"),
    ],
)
def test_normalize_email(raw: str, expected: str):
    assert normalize_email(raw) == expected


@pytest.mark.parametrize(
    ("email", "expected"),
    [
        ("farel@example.com", True),
        ("user.tag+test@sub.domain.co.id", True),
        ("invalid-email", False),
        ("user@.com", False),
        ("user@domain", False),
        ("", False),
    ],
)
def test_is_valid_email_syntax(email: str, expected: bool):
    assert is_valid_email_syntax(email) is expected


def test_extract_breach_names_nested_and_deduplicated():
    payload = {
        "breaches": [
            ["Adobe", "Canva", "Adobe"],
            "Dropbox",
            {"Name": "Canva"},
            {"name": "LinkedIn"},
        ]
    }
    assert _extract_breach_names(payload) == ["Adobe", "Canva", "Dropbox", "LinkedIn"]


@pytest.mark.asyncio
async def test_check_gravatar_found_and_not_found():
    mock_client = MagicMock(spec=httpx.AsyncClient)

    mock_client.get = AsyncMock(return_value=DummyResponse(200))
    found = await _check_gravatar(mock_client, "user@example.com")
    assert found.status == FindingStatus.FOUND
    assert found.url is not None
    assert "md5_hash" in found.metadata

    mock_client.get = AsyncMock(return_value=DummyResponse(404))
    not_found = await _check_gravatar(mock_client, "user@example.com")
    assert not_found.status == FindingStatus.NOT_FOUND


@pytest.mark.asyncio
async def test_check_breaches_404_treated_as_not_found():
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(return_value=DummyResponse(404))

    finding = await _check_breaches(mock_client, "clean@example.com")
    assert finding.status == FindingStatus.NOT_FOUND


@pytest.mark.asyncio
async def test_check_breaches_found_parses_list():
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(
        return_value=DummyResponse(200, json_data={"breaches": [["ServiceA", "ServiceB"]]})
    )

    finding = await _check_breaches(mock_client, "pwned@example.com")
    assert finding.status == FindingStatus.FOUND
    assert finding.metadata["breach_count"] == 2
    assert finding.metadata["breaches"] == ["ServiceA", "ServiceB"]


@pytest.mark.asyncio
async def test_scan_email_invalid_syntax():
    findings = await scan_email("bukan-email")

    assert len(findings) == 1
    assert findings[0].status == FindingStatus.ERROR
    assert findings[0].source == "Syntax Validator"


@pytest.mark.asyncio
async def test_scan_email_full_flow():
    async def fake_to_thread(func, *args, **kwargs):
        return ["10:alt1.aspmx.l.google.com"]

    async def fake_get(url: str, *args, **kwargs):
        if "gravatar.com/avatar" in url:
            return DummyResponse(200)
        if "xposedornot.com" in url:
            return DummyResponse(200, json_data={"breaches": [["SampleLeak"]]})
        raise AssertionError(f"URL tidak terduga: {url}")

    with (
        patch("modules.email_intel.asyncio.to_thread", side_effect=fake_to_thread),
        patch("modules.email_intel.httpx.AsyncClient") as mock_client_cls,
    ):
        mock_instance = mock_client_cls.return_value.__aenter__.return_value
        mock_instance.get = AsyncMock(side_effect=fake_get)

        findings = await scan_email("  Target@Example.COM ")

    sources = [f.source for f in findings]
    assert sources == ["DNS MX Lookup", "Gravatar", "XposedOrNot"]
    assert all(f.status == FindingStatus.FOUND for f in findings)
    assert all(f.target == "target@example.com" for f in findings)