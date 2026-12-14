import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
import httpx
import pytest

from core.models import FindingStatus
from modules.username_recon import (
    _check_single_site,
    _is_redirect_to_error,
    load_sites,
    scan_username,
)


class DummyResponse:
    def __init__(self, status_code: int, text: str = "", url: str = "https://example.com/user"):
        self.status_code = status_code
        self.text = text
        self.url = httpx.URL(url)


def test_load_sites_missing_file_raises(tmp_path: Path):
    missing = tmp_path / "tidak_ada.json"
    with pytest.raises(FileNotFoundError):
        load_sites(missing)


@pytest.mark.parametrize(
    ("final_url", "markers", "expected"),
    [
        ("https://example.com/login?next=/user", ["/login"], True),
        ("https://EXAMPLE.COM/Error/NotFound", ["/error/"], True),
        ("https://example.com/farelnanda/", ["/login", "/error/"], False),
        ("https://example.com/farelnanda", [], False),
    ],
)
def test_is_redirect_to_error(final_url: str, markers: list[str], expected: bool):
    assert _is_redirect_to_error(final_url, markers) is expected


@pytest.mark.asyncio
async def test_check_single_site_status_code_found_and_not_found():
    semaphore = asyncio.Semaphore(5)
    site_cfg = {
        "name": "GitHub",
        "url_template": "https://github.com/{username}",
        "detection": "status_code",
        "found_codes": [200],
        "not_found_codes": [404],
    }

    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(
        return_value=DummyResponse(
            status_code=200,
            text="<html><head><title>farel (Farel Nanda) · GitHub</title></head><body>ok</body></html>",
            url="https://github.com/farel",
        )
    )

    found_item = await _check_single_site(mock_client, semaphore, "farel", site_cfg)
    assert found_item.status == FindingStatus.FOUND
    assert found_item.url == "https://github.com/farel"
    assert found_item.title == "farel (Farel Nanda) · GitHub"
    assert found_item.metadata["redirected_to_error"] is False

    mock_client.get = AsyncMock(
        return_value=DummyResponse(
            status_code=404,
            text="<html><head><title>Page not found · GitHub</title></head></html>",
            url="https://github.com/missing_user",
        )
    )

    not_found_item = await _check_single_site(mock_client, semaphore, "missing_user", site_cfg)
    assert not_found_item.status == FindingStatus.NOT_FOUND
    assert not_found_item.url is None


@pytest.mark.asyncio
async def test_check_single_site_not_found_text():
    semaphore = asyncio.Semaphore(5)
    site_cfg = {
        "name": "Reddit",
        "url_template": "https://www.reddit.com/user/{username}/",
        "detection": "not_found_text",
        "not_found_strings": ["Sorry, nobody on Reddit goes by that name."],
    }

    mock_client = MagicMock(spec=httpx.AsyncClient)

    # HTTP 200 tetapi memuat teks akun tidak ada
    mock_client.get = AsyncMock(
        return_value=DummyResponse(
            status_code=200,
            text="<html><title>Reddit</title><body>SORRY, NOBODY ON REDDIT GOES BY THAT NAME.</body></html>",
            url="https://www.reddit.com/user/ghost99/",
        )
    )
    ghost_res = await _check_single_site(mock_client, semaphore, "ghost99", site_cfg)
    assert ghost_res.status == FindingStatus.NOT_FOUND
    assert ghost_res.url is None

    # HTTP 200 dan teks penanda tidak muncul -> FOUND
    mock_client.get = AsyncMock(
        return_value=DummyResponse(
            status_code=200,
            text="<html><title>u/farel - Reddit</title><body>Profile content</body></html>",
            url="https://www.reddit.com/user/farel/",
        )
    )
    active_res = await _check_single_site(mock_client, semaphore, "farel", site_cfg)
    assert active_res.status == FindingStatus.FOUND
    assert active_res.url == "https://www.reddit.com/user/farel/"


@pytest.mark.asyncio
async def test_check_single_site_error_url_contains_prevents_false_positive():
    semaphore = asyncio.Semaphore(5)
    site_cfg = {
        "name": "SampleSocial",
        "url_template": "https://sample.social/{username}",
        "detection": "status_code",
        "found_codes": [200],
        "not_found_codes": [404],
        "error_url_contains": ["/login", "/signup"],
    }

    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(
        return_value=DummyResponse(
            status_code=200,
            text="<html><title>Login - SampleSocial</title></html>",
            url="https://sample.social/login?reason=not_found",
        )
    )

    finding = await _check_single_site(mock_client, semaphore, "unknown_user", site_cfg)
    assert finding.status == FindingStatus.NOT_FOUND
    assert finding.url is None
    assert finding.metadata["redirected_to_error"] is True
    assert finding.metadata["final_url"] == "https://sample.social/login?reason=not_found"


@pytest.mark.asyncio
async def test_check_single_site_timeout_returns_error():
    semaphore = asyncio.Semaphore(5)
    site_cfg = {
        "name": "SlowPlatform",
        "url_template": "https://slow.example/{username}",
        "detection": "status_code",
    }

    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(side_effect=httpx.TimeoutException("Request timed out"))

    finding = await _check_single_site(mock_client, semaphore, "farel", site_cfg)
    assert finding.status == FindingStatus.ERROR
    assert finding.source == "SlowPlatform"
    assert "timeout" in (finding.summary or "").lower()
    assert finding.url is None


@pytest.mark.asyncio
async def test_scan_username_strips_at_and_aggregates_results(tmp_path: Path):
    sites_data = [
        {
            "name": "SiteFound",
            "url_template": "https://found.example/{username}",
            "detection": "status_code",
            "found_codes": [200],
            "not_found_codes": [404],
        },
        {
            "name": "SiteTimeout",
            "url_template": "https://timeout.example/{username}",
            "detection": "status_code",
            "found_codes": [200],
            "not_found_codes": [404],
        },
    ]
    sites_file = tmp_path / "sites.json"
    sites_file.write_text(json.dumps(sites_data), encoding="utf-8")

    async def fake_get(url: str, headers: dict | None = None):
        if "found.example/farel" in url:
            return DummyResponse(
                status_code=200,
                text="<html><title>Farel Profile</title></html>",
                url=url,
            )
        if "timeout.example/farel" in url:
            raise httpx.TimeoutException("Connection timed out")
        raise AssertionError(f"URL tidak terduga: {url}")

    with patch("modules.username_recon.httpx.AsyncClient") as mock_client_cls:
        mock_instance = mock_client_cls.return_value.__aenter__.return_value
        mock_instance.get = AsyncMock(side_effect=fake_get)

        results = await scan_username("@farel", concurrency=2, sites_file=sites_file)

    assert len(results) == 2
    assert all(item.target == "farel" for item in results)

    by_source = {item.source: item for item in results}
    assert by_source["SiteFound"].status == FindingStatus.FOUND
    assert by_source["SiteFound"].url == "https://found.example/farel"
    assert by_source["SiteTimeout"].status == FindingStatus.ERROR