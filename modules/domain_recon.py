import asyncio
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import httpx
import whois

from core.models import FindingStatus, OSINTFinding

DNS_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT")
MAX_SUBDOMAINS_DISPLAY = 25


def normalize_target(raw_target: str) -> tuple[str, bool]:
    """
    Membersihkan input menjadi host/domain atau IP.
    Mengembalikan (host_bersih, is_ip).
    """
    cleaned = raw_target.strip().lower()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        cleaned = parsed.hostname or cleaned
    else:
        cleaned = cleaned.split("/")[0]
        if cleaned.startswith("[") and "]" in cleaned:
            cleaned = cleaned[1 : cleaned.index("]")]
        elif cleaned.count(":") == 1:
            # Hanya potong port jika formatnya host:port (bukan IPv6 multi-colon)
            cleaned = cleaned.split(":", 1)[0]

    cleaned = cleaned.rstrip(".")

    try:
        ipaddress.ip_address(cleaned)
        return cleaned, True
    except ValueError:
        return cleaned, False


def _is_valid_domain(domain: str) -> bool:
    if not domain or "." not in domain or len(domain) > 253:
        return False
    pattern = re.compile(
        r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$"
    )
    return bool(pattern.match(domain))


def _lookup_whois(domain: str) -> dict[str, Any]:
    data = whois.whois(domain)

    def _first_or_list(val: Any) -> Any:
        if isinstance(val, list):
            unique_items = []
            for item in val:
                s = str(item).strip()
                if s and s not in unique_items:
                    unique_items.append(s)
            return unique_items[:5] if len(unique_items) > 1 else (unique_items[0] if unique_items else None)
        return str(val).strip() if val is not None else None

    return {
        "registrar": _first_or_list(getattr(data, "registrar", None)),
        "creation_date": _first_or_list(getattr(data, "creation_date", None)),
        "expiration_date": _first_or_list(getattr(data, "expiration_date", None)),
        "name_servers": _first_or_list(getattr(data, "name_servers", None)),
        "org": _first_or_list(getattr(data, "org", None)),
        "country": _first_or_list(getattr(data, "country", None)),
    }


def _query_dns_records(domain: str) -> dict[str, list[str]]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 2.0

    records: dict[str, list[str]] = {}
    for rtype in DNS_RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype)
            values = [rdata.to_text().strip('"') for rdata in answers]
            if values:
                records[rtype] = values
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
        except Exception:
            continue
    return records


async def _fetch_subdomains(client: httpx.AsyncClient, domain: str) -> OSINTFinding:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = await client.get(url, timeout=15.0)
        if resp.status_code != 200:
            return OSINTFinding(
                module="domain_recon",
                category="domain_network",
                target=domain,
                source="crt.sh",
                status=FindingStatus.ERROR,
                summary=f"HTTP {resp.status_code} saat mengambil Certificate Transparency",
            )

        payload = resp.json()
        subdomains: set[str] = set()
        for entry in payload if isinstance(payload, list) else []:
            name_value = str(entry.get("name_value", ""))
            for line in name_value.splitlines():
                candidate = line.strip().lower().lstrip("*.")
                if candidate == domain or candidate.endswith(f".{domain}"):
                    subdomains.add(candidate)

        sorted_subs = sorted(subdomains)
        if not sorted_subs:
            return OSINTFinding(
                module="domain_recon",
                category="domain_network",
                target=domain,
                source="crt.sh",
                status=FindingStatus.NOT_FOUND,
                summary="Tidak ada subdomain tercatat di crt.sh",
            )

        preview = ", ".join(sorted_subs[:5])
        suffix = f" (+{len(sorted_subs) - 5} lainnya)" if len(sorted_subs) > 5 else ""
        return OSINTFinding(
            module="domain_recon",
            category="domain_network",
            target=domain,
            source="crt.sh",
            status=FindingStatus.FOUND,
            url=f"https://crt.sh/?q=%25.{domain}",
            summary=f"{len(sorted_subs)} subdomain: {preview}{suffix}",
            metadata={
                "total_count": len(sorted_subs),
                "subdomains": sorted_subs[:MAX_SUBDOMAINS_DISPLAY],
            },
        )
    except httpx.TimeoutException:
        return OSINTFinding(
            module="domain_recon",
            category="domain_network",
            target=domain,
            source="crt.sh",
            status=FindingStatus.ERROR,
            summary="Timeout saat mengakses crt.sh",
        )
    except Exception as exc:
        return OSINTFinding(
            module="domain_recon",
            category="domain_network",
            target=domain,
            source="crt.sh",
            status=FindingStatus.ERROR,
            summary=f"Gagal memuat subdomain: {type(exc).__name__}",
        )


async def _fetch_ip_info(client: httpx.AsyncClient, target_label: str, ip_addr: str) -> OSINTFinding:
    url = f"http://ip-api.com/json/{ip_addr}"
    try:
        resp = await client.get(url, timeout=8.0)
        if resp.status_code != 200:
            return OSINTFinding(
                module="domain_recon",
                category="domain_network",
                target=target_label,
                source="IP Geolocation",
                status=FindingStatus.ERROR,
                summary=f"HTTP {resp.status_code} dari layanan IP lookup",
            )

        data = resp.json()
        if data.get("status") != "success":
            return OSINTFinding(
                module="domain_recon",
                category="domain_network",
                target=target_label,
                source="IP Geolocation",
                status=FindingStatus.NOT_FOUND,
                summary=data.get("message", "Informasi IP tidak tersedia"),
            )

        city = data.get("city") or "-"
        country = data.get("country") or "-"
        isp = data.get("isp") or "-"
        asn = data.get("as") or "-"

        return OSINTFinding(
            module="domain_recon",
            category="domain_network",
            target=target_label,
            source="IP Geolocation",
            status=FindingStatus.FOUND,
            summary=f"{ip_addr} | {city}, {country} | {isp}",
            metadata={
                "ip": ip_addr,
                "country": country,
                "region": data.get("regionName"),
                "city": city,
                "isp": isp,
                "asn": asn,
                "lat": data.get("lat"),
                "lon": data.get("lon"),
            },
        )
    except Exception as exc:
        return OSINTFinding(
            module="domain_recon",
            category="domain_network",
            target=target_label,
            source="IP Geolocation",
            status=FindingStatus.ERROR,
            summary=f"Gagal mengambil info IP: {type(exc).__name__}",
        )


async def scan_domain_or_ip(raw_target: str) -> list[OSINTFinding]:
    host, is_ip = normalize_target(raw_target)
    findings: list[OSINTFinding] = []

    if not is_ip and not _is_valid_domain(host):
        return [
            OSINTFinding(
                module="domain_recon",
                category="domain_network",
                target=raw_target,
                source="Input Validator",
                status=FindingStatus.ERROR,
                summary="Format domain atau IP address tidak valid",
            )
        ]

    headers = {"User-Agent": "LacakKali-OSINT/1.0"}
    async with httpx.AsyncClient(headers=headers, follow_redirects=True) as client:
        if is_ip:
            ip_finding = await _fetch_ip_info(client, host, host)
            return [ip_finding]

        whois_task = asyncio.to_thread(_lookup_whois, host)
        dns_task = asyncio.to_thread(_query_dns_records, host)
        sub_task = _fetch_subdomains(client, host)

        whois_res, dns_res, sub_finding = await asyncio.gather(
            whois_task, dns_task, sub_task, return_exceptions=True
        )

        # 1. WHOIS
        if isinstance(whois_res, Exception):
            findings.append(
                OSINTFinding(
                    module="domain_recon",
                    category="domain_network",
                    target=host,
                    source="WHOIS",
                    status=FindingStatus.ERROR,
                    summary=f"WHOIS gagal: {type(whois_res).__name__}",
                )
            )
        else:
            registrar = whois_res.get("registrar") or "Tidak diketahui"
            exp = whois_res.get("expiration_date") or "-"
            findings.append(
                OSINTFinding(
                    module="domain_recon",
                    category="domain_network",
                    target=host,
                    source="WHOIS",
                    status=FindingStatus.FOUND if whois_res.get("registrar") else FindingStatus.UNKNOWN,
                    summary=f"Registrar: {registrar} | Exp: {exp}",
                    metadata=whois_res,
                )
            )

        # 2. DNS Records
        resolved_ips: list[str] = []
        if isinstance(dns_res, Exception):
            findings.append(
                OSINTFinding(
                    module="domain_recon",
                    category="domain_network",
                    target=host,
                    source="DNS Resolver",
                    status=FindingStatus.ERROR,
                    summary=f"DNS query gagal: {type(dns_res).__name__}",
                )
            )
        elif not dns_res:
            findings.append(
                OSINTFinding(
                    module="domain_recon",
                    category="domain_network",
                    target=host,
                    source="DNS Resolver",
                    status=FindingStatus.NOT_FOUND,
                    summary="Tidak ada record DNS utama ditemukan",
                )
            )
        else:
            resolved_ips = list(dns_res.get("A", []))
            ringkasan_dns = ", ".join(
                f"{k}({len(v)})" for k, v in dns_res.items()
            )
            findings.append(
                OSINTFinding(
                    module="domain_recon",
                    category="domain_network",
                    target=host,
                    source="DNS Resolver",
                    status=FindingStatus.FOUND,
                    summary=ringkasan_dns,
                    metadata=dns_res,
                )
            )

        # 3. Subdomains
        if isinstance(sub_finding, Exception):
            findings.append(
                OSINTFinding(
                    module="domain_recon",
                    category="domain_network",
                    target=host,
                    source="crt.sh",
                    status=FindingStatus.ERROR,
                    summary=f"Subdomain lookup gagal: {type(sub_finding).__name__}",
                )
            )
        else:
            findings.append(sub_finding)

        # 4. IP Geolocation dari record A pertama (jika ada)
        if resolved_ips:
            ip_finding = await _fetch_ip_info(client, host, resolved_ips[0])
            findings.append(ip_finding)

    return findings