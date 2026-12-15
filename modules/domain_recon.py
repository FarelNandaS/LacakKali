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

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def normalize_domain_target(raw_target: str) -> tuple[str | None, str | None]:
    """
    Membersihkan dan memvalidasi input khusus domain.
    Mengembalikan (domain_bersih, error_reason).
    Jika error_reason tidak None, berarti input bukan domain valid (termasuk jika berupa IP).
    """
    if not raw_target or not raw_target.strip():
        return None, "Target domain tidak boleh kosong"

    cleaned = raw_target.strip().lower()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        cleaned = parsed.hostname or ""
    else:
        cleaned = cleaned.split("/")[0]
        if cleaned.startswith("[") and "]" in cleaned:
            cleaned = cleaned[1 : cleaned.index("]")]
        elif cleaned.count(":") == 1:
            cleaned = cleaned.split(":", 1)[0]

    cleaned = cleaned.rstrip(".")

    if not cleaned:
        return None, "Format domain tidak valid"

    # Tolak alamat IPv4 maupun IPv6 karena modul ini khusus domain
    try:
        ipaddress.ip_address(cleaned)
        return None, "Input berupa alamat IP tidak didukung di modul domain_recon; gunakan modul IP Scan"
    except ValueError:
        pass

    if not DOMAIN_PATTERN.match(cleaned):
        return None, f"'{cleaned}' bukan nama domain yang valid"

    return cleaned, None


def _query_dns_sync(domain: str) -> list[OSINTFinding]:
    record_types = ["A", "AAAA", "MX", "NS", "TXT"]
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 6.0

    findings: list[OSINTFinding] = []
    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            values: list[str] = []
            for rdata in answers:
                if rtype == "MX":
                    values.append(f"{rdata.preference} {str(rdata.exchange).rstrip('.')}")
                elif rtype == "TXT":
                    txt_parts = [
                        part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                        for part in getattr(rdata, "strings", [str(rdata)])
                    ]
                    values.append("".join(txt_parts).strip('"'))
                else:
                    values.append(str(rdata).rstrip("."))

            findings.append(
                OSINTFinding(
                    module="domain_recon",
                    category="domain_infra",
                    target=domain,
                    source=f"DNS {rtype}",
                    status=FindingStatus.FOUND if values else FindingStatus.NOT_FOUND,
                    summary=", ".join(values[:6]) if values else f"Tidak ada record {rtype}",
                    metadata={"record_type": rtype, "records": values, "count": len(values)},
                )
            )
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            findings.append(
                OSINTFinding(
                    module="domain_recon",
                    category="domain_infra",
                    target=domain,
                    source=f"DNS {rtype}",
                    status=FindingStatus.NOT_FOUND,
                    summary=f"Tidak ada record {rtype}",
                    metadata={"record_type": rtype, "records": [], "count": 0},
                )
            )
        except dns.exception.DNSException as exc:
            findings.append(
                OSINTFinding(
                    module="domain_recon",
                    category="domain_infra",
                    target=domain,
                    source=f"DNS {rtype}",
                    status=FindingStatus.ERROR,
                    summary=f"Gagal query DNS {rtype}: {type(exc).__name__}",
                    metadata={"record_type": rtype},
                )
            )

    return findings


def _query_whois_sync(domain: str) -> OSINTFinding:
    try:
        info = whois.whois(domain)
        get_field = info.get if isinstance(info, dict) else lambda key: getattr(info, key, None)
        registrar_value = get_field("registrar")
        registrar = registrar_value if isinstance(registrar_value, str) else (
            registrar_value[0] if isinstance(registrar_value, list) and registrar_value else None
        )
        creation_value = get_field("creation_date")
        creation_date = creation_value[0] if isinstance(creation_value, list) and creation_value else creation_value
        expiration_value = get_field("expiration_date")
        expiration_date = expiration_value[0] if isinstance(expiration_value, list) and expiration_value else expiration_value

        domain_name = get_field("domain_name")
        if not registrar and not creation_date and not domain_name:
            return OSINTFinding(
                module="domain_recon",
                category="domain_infra",
                target=domain,
                source="WHOIS",
                status=FindingStatus.NOT_FOUND,
                summary="Data WHOIS tidak ditemukan atau disembunyikan",
            )

        summary_parts = []
        if registrar:
            summary_parts.append(f"Registrar: {registrar}")
        if creation_date:
            summary_parts.append(f"Created: {creation_date}")
        if expiration_date:
            summary_parts.append(f"Expires: {expiration_date}")

        return OSINTFinding(
            module="domain_recon",
            category="domain_infra",
            target=domain,
            source="WHOIS",
            status=FindingStatus.FOUND,
            summary=" | ".join(summary_parts) if summary_parts else "Data WHOIS tersedia",
            metadata={
                "domain_name": domain_name,
                "registrar": registrar,
                "creation_date": str(creation_date) if creation_date else None,
                "expiration_date": str(expiration_date) if expiration_date else None,
                "name_servers": get_field("name_servers"),
            },
        )
    except Exception as exc:
        return OSINTFinding(
            module="domain_recon",
            category="domain_infra",
            target=domain,
            source="WHOIS",
            status=FindingStatus.ERROR,
            summary=f"Gagal mengambil WHOIS: {type(exc).__name__}",
        )


async def _fetch_subdomains(client: httpx.AsyncClient, domain: str) -> OSINTFinding:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = await client.get(url)
        if resp.status_code != 200:
            return OSINTFinding(
                module="domain_recon",
                category="domain_infra",
                target=domain,
                source="crt.sh",
                status=FindingStatus.ERROR,
                summary=f"HTTP {resp.status_code} dari crt.sh",
            )

        payload: list[dict[str, Any]] = resp.json()
        subdomains: set[str] = set()

        for entry in payload:
            raw_names = str(entry.get("name_value") or "")
            for line in raw_names.splitlines():
                candidate = line.strip().lower()
                while candidate.startswith("*."):
                    candidate = candidate[2:]
                candidate = candidate.rstrip(".")
                if candidate == domain or candidate.endswith(f".{domain}"):
                    subdomains.add(candidate)

        sorted_subs = sorted(subdomains)
        if not sorted_subs:
            return OSINTFinding(
                module="domain_recon",
                category="domain_infra",
                target=domain,
                source="crt.sh",
                status=FindingStatus.NOT_FOUND,
                summary="Tidak ada subdomain ditemukan di crt.sh",
                metadata={"subdomains": [], "total_count": 0},
            )

        return OSINTFinding(
            module="domain_recon",
            category="domain_infra",
            target=domain,
            source="crt.sh",
            status=FindingStatus.FOUND,
            summary=f"Ditemukan {len(sorted_subs)} subdomain unik: {', '.join(sorted_subs[:5])}",
            metadata={"subdomains": sorted_subs, "total_count": len(sorted_subs)},
        )
    except httpx.TimeoutException:
        return OSINTFinding(
            module="domain_recon",
            category="domain_infra",
            target=domain,
            source="crt.sh",
            status=FindingStatus.ERROR,
            summary="Timeout saat query subdomain ke crt.sh",
        )
    except Exception as exc:
        return OSINTFinding(
            module="domain_recon",
            category="domain_infra",
            target=domain,
            source="crt.sh",
            status=FindingStatus.ERROR,
            summary=f"Gagal memproses data crt.sh: {type(exc).__name__}",
        )


async def scan_domain(raw_target: str, timeout: float = 12.0) -> list[OSINTFinding]:
    """Entry point asinkron khusus analisis domain (menolak alamat IP)."""
    domain, err = normalize_domain_target(raw_target)
    if err or domain is None:
        return [
            OSINTFinding(
                module="domain_recon",
                category="domain_infra",
                target=raw_target.strip(),
                source="Domain Validator",
                status=FindingStatus.ERROR,
                summary=err or "Input domain tidak valid",
            )
        ]

    dns_task = asyncio.to_thread(_query_dns_sync, domain)
    whois_task = asyncio.to_thread(_query_whois_sync, domain)

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=True,
        headers={"User-Agent": "LacakKali-OSINT/1.0"},
    ) as client:
        sub_task = _fetch_subdomains(client, domain)
        dns_findings, whois_finding, sub_finding = await asyncio.gather(
            dns_task,
            whois_task,
            sub_task,
        )

    return [*dns_findings, whois_finding, sub_finding]