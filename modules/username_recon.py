import asyncio
import json
import random
from pathlib import Path
from typing import Any
from bs4 import BeautifulSoup
import httpx

from core.models import FindingStatus, OSINTFinding

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Firefox/128.0 Safari/537.36",
]


def load_sites(sites_path: Path) -> list[dict[str, Any]]:
    if not sites_path.exists():
        raise FileNotFoundError(f"File konfigurasi situs tidak ditemukan: {sites_path}")
    return json.loads(sites_path.read_text(encoding="utf-8"))


def _extract_page_title(html: str) -> str | None:
    soup = BeautifulSoup(html, "html.parser")
    if soup.title and soup.title.string:
        return " ".join(soup.title.string.split()).strip()
    return None


def _is_redirect_to_error(final_url: str, error_url_markers: list[str]) -> bool:
    lowered_url = final_url.lower()
    return any(marker.lower() in lowered_url for marker in error_url_markers if marker)


async def _check_single_site(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    username: str,
    site: dict[str, Any],
) -> OSINTFinding:
    url = site["url_template"].format(username=username)
    site_name = site["name"]
    detection = site.get("detection", "status_code")
    error_url_markers = site.get("error_url_contains", [])

    headers = {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9,id;q=0.8",
    }

    async with semaphore:
        try:
            response = await client.get(url, headers=headers)
            final_url = str(response.url)
            body_text = response.text
            title = _extract_page_title(body_text)
            redirected_to_error = _is_redirect_to_error(final_url, error_url_markers)

            if redirected_to_error:
                status = FindingStatus.NOT_FOUND
                summary = "Diarahkan ke halaman login/error (profil tidak ditemukan)"
            elif detection == "not_found_text":
                not_found_markers = site.get("not_found_strings", [])
                is_missing = any(marker.lower() in body_text.lower() for marker in not_found_markers)

                if response.status_code == 404 or is_missing:
                    status = FindingStatus.NOT_FOUND
                    summary = "Profil tidak ditemukan"
                elif response.status_code == 200:
                    status = FindingStatus.FOUND
                    summary = title or "Profil terdeteksi aktif"
                else:
                    status = FindingStatus.UNKNOWN
                    summary = f"HTTP {response.status_code}"
            else:
                found_codes = site.get("found_codes", [200])
                not_found_codes = site.get("not_found_codes", [404])

                if response.status_code in found_codes:
                    status = FindingStatus.FOUND
                    summary = title or "Profil terdeteksi aktif"
                elif response.status_code in not_found_codes:
                    status = FindingStatus.NOT_FOUND
                    summary = "Profil tidak ditemukan"
                else:
                    status = FindingStatus.UNKNOWN
                    summary = f"HTTP {response.status_code}"

            return OSINTFinding(
                module="username_recon",
                category="username_social",
                target=username,
                source=site_name,
                status=status,
                url=final_url if status == FindingStatus.FOUND else None,
                title=title if status == FindingStatus.FOUND else None,
                summary=summary,
                metadata={
                    "http_status": response.status_code,
                    "requested_url": url,
                    "final_url": final_url,
                    "redirected_to_error": redirected_to_error,
                },
            )

        except httpx.TimeoutException:
            return OSINTFinding(
                module="username_recon",
                category="username_social",
                target=username,
                source=site_name,
                status=FindingStatus.ERROR,
                summary="Request timeout",
                metadata={"requested_url": url},
            )
        except httpx.RequestError as exc:
            return OSINTFinding(
                module="username_recon",
                category="username_social",
                target=username,
                source=site_name,
                status=FindingStatus.ERROR,
                summary=f"Network error: {type(exc).__name__}",
                metadata={"requested_url": url},
            )


async def scan_username(
    username: str,
    concurrency: int = 10,
    timeout: float = 10.0,
    sites_file: str | Path = "data/sites.json",
) -> list[OSINTFinding]:
    clean_username = username.strip().lstrip("@")
    sites = load_sites(Path(sites_file))
    semaphore = asyncio.Semaphore(concurrency)

    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=True,
        limits=limits,
    ) as client:
        tasks = [
            _check_single_site(client, semaphore, clean_username, site)
            for site in sites
        ]
        results = await asyncio.gather(*tasks)

    return list(results)