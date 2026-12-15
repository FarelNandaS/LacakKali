import asyncio
import hashlib
import re
from typing import Any

import dns.exception
import dns.resolver
import httpx

from core.models import FindingStatus, OSINTFinding

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


def normalize_email(raw_email: str) -> str:
    return raw_email.strip().lower()


def is_valid_email_syntax(email: str) -> bool:
    return bool(EMAIL_REGEX.match(email))


def _query_mx_records(domain: str) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 2.0

    answers = resolver.resolve(domain, "MX")
    records: list[str] = []
    for rdata in answers:
        exchange = str(getattr(rdata, "exchange", rdata)).rstrip(".").lower()
        pref = getattr(rdata, "preference", None)
        records.append(f"{pref}:{exchange}" if pref is not None else exchange)
    return records


async def _check_gravatar(client: httpx.AsyncClient, email: str) -> OSINTFinding:
    email_hash = hashlib.md5(email.encode("utf-8")).hexdigest()
    avatar_url = f"https://www.gravatar.com/avatar/{email_hash}?d=404"
    profile_url = f"https://www.gravatar.com/{email_hash}"

    try:
        resp = await client.get(avatar_url, timeout=8.0)
        if resp.status_code == 200:
            return OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="Gravatar",
                status=FindingStatus.FOUND,
                url=profile_url,
                summary="Avatar & profil Gravatar terdeteksi aktif",
                metadata={"md5_hash": email_hash, "avatar_url": avatar_url},
            )
        if resp.status_code == 404:
            return OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="Gravatar",
                status=FindingStatus.NOT_FOUND,
                summary="Tidak ada profil Gravatar terdaftar",
                metadata={"md5_hash": email_hash},
            )
        return OSINTFinding(
            module="email_intel",
            category="email_breach",
            target=email,
            source="Gravatar",
            status=FindingStatus.UNKNOWN,
            summary=f"Respons tidak terduga (HTTP {resp.status_code})",
            metadata={"md5_hash": email_hash, "http_status": resp.status_code},
        )
    except httpx.TimeoutException:
        return OSINTFinding(
            module="email_intel",
            category="email_breach",
            target=email,
            source="Gravatar",
            status=FindingStatus.ERROR,
            summary="Timeout saat mengecek Gravatar",
        )
    except httpx.RequestError as exc:
        return OSINTFinding(
            module="email_intel",
            category="email_breach",
            target=email,
            source="Gravatar",
            status=FindingStatus.ERROR,
            summary=f"Gagal mengecek Gravatar: {type(exc).__name__}",
        )


def _extract_breach_names(payload: Any) -> list[str]:
    names: list[str] = []
    if not isinstance(payload, dict):
        return names

    breaches = payload.get("breaches")
    if isinstance(breaches, list):
        for item in breaches:
            if isinstance(item, str) and item.strip():
                names.append(item.strip())
            elif isinstance(item, list):
                for sub in item:
                    if isinstance(sub, str) and sub.strip():
                        names.append(sub.strip())
            elif isinstance(item, dict):
                candidate = item.get("Name") or item.get("name") or item.get("breach")
                if candidate:
                    names.append(str(candidate).strip())

    # Deduplikasi sambil mempertahankan urutan
    unique_names: list[str] = []
    for n in names:
        if n not in unique_names:
            unique_names.append(n)
    return unique_names


async def _check_breaches(client: httpx.AsyncClient, email: str) -> OSINTFinding:
    url = f"https://api.xposedornot.com/v1/check-email/{email}"
    try:
        resp = await client.get(url, timeout=12.0)
        if resp.status_code == 404:
            return OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="XposedOrNot",
                status=FindingStatus.NOT_FOUND,
                summary="Tidak ditemukan dalam daftar kebocoran data publik",
            )
        if resp.status_code == 429:
            return OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="XposedOrNot",
                status=FindingStatus.ERROR,
                summary="Rate limit tercapai (HTTP 429), coba beberapa saat lagi",
            )
        if resp.status_code != 200:
            return OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="XposedOrNot",
                status=FindingStatus.ERROR,
                summary=f"HTTP {resp.status_code} saat memeriksa kebocoran data",
            )

        data = resp.json()
        breach_names = _extract_breach_names(data)
        if not breach_names:
            return OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="XposedOrNot",
                status=FindingStatus.NOT_FOUND,
                summary="Tidak ada riwayat kebocoran tercatat",
            )

        preview = ", ".join(breach_names[:6])
        suffix = f" (+{len(breach_names) - 6} lainnya)" if len(breach_names) > 6 else ""
        return OSINTFinding(
            module="email_intel",
            category="email_breach",
            target=email,
            source="XposedOrNot",
            status=FindingStatus.FOUND,
            summary=f"{len(breach_names)} kebocoran: {preview}{suffix}",
            metadata={"breach_count": len(breach_names), "breaches": breach_names},
        )

    except httpx.TimeoutException:
        return OSINTFinding(
            module="email_intel",
            category="email_breach",
            target=email,
            source="XposedOrNot",
            status=FindingStatus.ERROR,
            summary="Timeout saat menghubungi API kebocoran data",
        )
    except Exception as exc:
        return OSINTFinding(
            module="email_intel",
            category="email_breach",
            target=email,
            source="XposedOrNot",
            status=FindingStatus.ERROR,
            summary=f"Gagal memeriksa kebocoran: {type(exc).__name__}",
        )


async def scan_email(raw_email: str) -> list[OSINTFinding]:
    email = normalize_email(raw_email)
    if not is_valid_email_syntax(email):
        return [
            OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=raw_email,
                source="Syntax Validator",
                status=FindingStatus.ERROR,
                summary="Format alamat email tidak valid",
            )
        ]

    _, domain = email.split("@", 1)
    findings: list[OSINTFinding] = []

    # 1. Validasi MX Record
    try:
        mx_records = await asyncio.to_thread(_query_mx_records, domain)
        if mx_records:
            findings.append(
                OSINTFinding(
                    module="email_intel",
                    category="email_breach",
                    target=email,
                    source="DNS MX Lookup",
                    status=FindingStatus.FOUND,
                    summary=f"{len(mx_records)} MX record aktif: {', '.join(mx_records[:3])}",
                    metadata={"domain": domain, "mx_records": mx_records},
                )
            )
        else:
            findings.append(
                OSINTFinding(
                    module="email_intel",
                    category="email_breach",
                    target=email,
                    source="DNS MX Lookup",
                    status=FindingStatus.NOT_FOUND,
                    summary=f"Domain '{domain}' tidak memiliki MX record",
                    metadata={"domain": domain, "mx_records": []},
                )
            )
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        findings.append(
            OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="DNS MX Lookup",
                status=FindingStatus.NOT_FOUND,
                summary=f"MX record tidak ditemukan untuk domain '{domain}'",
                metadata={"domain": domain},
            )
        )
    except Exception as exc:
        findings.append(
            OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="DNS MX Lookup",
                status=FindingStatus.ERROR,
                summary=f"Gagal query MX record: {type(exc).__name__}",
            )
        )

    # 2. Cek Gravatar & Kebocoran Data secara paralel
    headers = {"User-Agent": "LacakKali-OSINT/1.0"}
    async with httpx.AsyncClient(headers=headers, follow_redirects=True) as client:
        gravatar_res, breach_res = await asyncio.gather(
            _check_gravatar(client, email),
            _check_breaches(client, email),
            return_exceptions=True,
        )

    if isinstance(gravatar_res, BaseException):
        if not isinstance(gravatar_res, Exception):
            raise gravatar_res
        findings.append(
            OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="Gravatar",
                status=FindingStatus.ERROR,
                summary=f"Gravatar error: {type(gravatar_res).__name__}",
            )
        )
    else:
        findings.append(gravatar_res)

    if isinstance(breach_res, BaseException):
        if not isinstance(breach_res, Exception):
            raise breach_res
        findings.append(
            OSINTFinding(
                module="email_intel",
                category="email_breach",
                target=email,
                source="XposedOrNot",
                status=FindingStatus.ERROR,
                summary=f"Breach check error: {type(breach_res).__name__}",
            )
        )
    else:
        findings.append(breach_res)

    return findings