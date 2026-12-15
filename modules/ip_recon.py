import asyncio
import ipaddress
import socket
from typing import Any

import httpx

from core.models import FindingStatus, OSINTFinding

COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def classify_ip(raw_ip: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address | None, str]:
    """
    Memvalidasi string IP dan mengembalikan (ip_obj, classification).
    Klasifikasi: invalid, loopback, private, link_local, multicast, reserved, public.
    """
    cleaned = raw_ip.strip()
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return None, "invalid"

    if ip_obj.is_loopback:
        return ip_obj, "loopback"
    if ip_obj.is_private:
        return ip_obj, "private"
    if ip_obj.is_link_local:
        return ip_obj, "link_local"
    if ip_obj.is_multicast:
        return ip_obj, "multicast"
    if ip_obj.is_reserved:
        return ip_obj, "reserved"
    return ip_obj, "public"


def _reverse_dns_sync(ip_str: str) -> list[str]:
    try:
        host, aliases, _ = socket.gethostbyaddr(ip_str)
        names = [host] + [a for a in aliases if a != host]
        return names
    except socket.herror:
        return []
    except Exception:
        return []


async def _fetch_ip_geolocation(client: httpx.AsyncClient, ip_str: str) -> OSINTFinding:
    url = f"http://ip-api.com/json/{ip_str}"
    try:
        resp = await client.get(url, timeout=8.0)
        if resp.status_code != 200:
            return OSINTFinding(
                module="ip_recon",
                category="ip_intel",
                target=ip_str,
                source="IP Geolocation & ASN",
                status=FindingStatus.ERROR,
                summary=f"HTTP {resp.status_code} dari layanan IP lookup",
            )

        data: dict[str, Any] = resp.json()
        if data.get("status") != "success":
            return OSINTFinding(
                module="ip_recon",
                category="ip_intel",
                target=ip_str,
                source="IP Geolocation & ASN",
                status=FindingStatus.NOT_FOUND,
                summary=str(data.get("message") or "Informasi geolokasi tidak tersedia"),
            )

        city = data.get("city") or "-"
        region = data.get("regionName") or "-"
        country = data.get("country") or "-"
        isp = data.get("isp") or "-"
        asn = data.get("as") or "-"

        return OSINTFinding(
            module="ip_recon",
            category="ip_intel",
            target=ip_str,
            source="IP Geolocation & ASN",
            status=FindingStatus.FOUND,
            summary=f"{city}, {region}, {country} | {isp} | {asn}",
            metadata={
                "ip": ip_str,
                "country": country,
                "region": region,
                "city": city,
                "isp": isp,
                "asn": asn,
                "org": data.get("org"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
            },
        )
    except httpx.TimeoutException:
        return OSINTFinding(
            module="ip_recon",
            category="ip_intel",
            target=ip_str,
            source="IP Geolocation & ASN",
            status=FindingStatus.ERROR,
            summary="Timeout saat mengambil geolokasi IP",
        )
    except Exception as exc:
        return OSINTFinding(
            module="ip_recon",
            category="ip_intel",
            target=ip_str,
            source="IP Geolocation & ASN",
            status=FindingStatus.ERROR,
            summary=f"Gagal mengambil geolokasi IP: {type(exc).__name__}",
        )


async def _check_single_port(
    ip_str: str,
    port: int,
    semaphore: asyncio.Semaphore,
    timeout: float,
) -> dict[str, Any] | None:
    service_name = COMMON_PORTS.get(port, "TCP")
    async with semaphore:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip_str, port),
                timeout=timeout,
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return {"port": port, "service": service_name, "state": "open"}
        except (asyncio.TimeoutError, TimeoutError, OSError):
            return None


async def scan_common_ports(
    ip_str: str,
    ports: list[int] | None = None,
    timeout: float = 0.8,
    concurrency: int = 20,
) -> OSINTFinding:
    """Memindai daftar port umum secara asinkron dengan batas timeout ketat."""
    target_ports = ports if ports is not None else sorted(COMMON_PORTS.keys())
    semaphore = asyncio.Semaphore(max(1, concurrency))

    tasks = [
        _check_single_port(ip_str, port, semaphore, timeout)
        for port in target_ports
    ]
    results = await asyncio.gather(*tasks)
    open_ports = [item for item in results if item is not None]

    if open_ports:
        formatted = ", ".join(f"{item['port']}/{item['service']}" for item in open_ports)
        return OSINTFinding(
            module="ip_recon",
            category="ip_intel",
            target=ip_str,
            source="Common Port Scan",
            status=FindingStatus.FOUND,
            summary=f"Port terbuka ({len(open_ports)}): {formatted}",
            metadata={
                "ip": ip_str,
                "scanned_ports": target_ports,
                "open_ports": open_ports,
                "timeout_sec": timeout,
            },
        )

    return OSINTFinding(
        module="ip_recon",
        category="ip_intel",
        target=ip_str,
        source="Common Port Scan",
        status=FindingStatus.NOT_FOUND,
        summary=f"Tidak ada port umum terbuka dalam {len(target_ports)} port yang dicek (timeout {timeout}s)",
        metadata={
            "ip": ip_str,
            "scanned_ports": target_ports,
            "open_ports": [],
            "timeout_sec": timeout,
        },
    )


async def scan_ip_address(
    raw_ip: str,
    check_ports: bool = False,
    ports: list[int] | None = None,
    port_timeout: float = 0.8,
) -> list[OSINTFinding]:
    """Entry point asinkron untuk menganalisis alamat IPv4 atau IPv6."""
    ip_obj, ip_type = classify_ip(raw_ip)
    cleaned_ip = raw_ip.strip()

    if ip_obj is None:
        return [
            OSINTFinding(
                module="ip_recon",
                category="ip_intel",
                target=cleaned_ip,
                source="IP Validator",
                status=FindingStatus.ERROR,
                summary="Alamat IPv4 atau IPv6 tidak valid",
            )
        ]

    ip_str = str(ip_obj)
    version_label = f"IPv{ip_obj.version}"
    findings: list[OSINTFinding] = [
        OSINTFinding(
            module="ip_recon",
            category="ip_intel",
            target=ip_str,
            source="IP Classification",
            status=FindingStatus.FOUND,
            summary=f"{version_label} | Tipe: {ip_type}",
            metadata={
                "ip": ip_str,
                "version": ip_obj.version,
                "classification": ip_type,
                "is_global": ip_obj.is_global,
            },
        )
    ]

    # Reverse DNS (PTR)
    ptr_records = await asyncio.to_thread(_reverse_dns_sync, ip_str)
    if ptr_records:
        findings.append(
            OSINTFinding(
                module="ip_recon",
                category="ip_intel",
                target=ip_str,
                source="Reverse DNS (PTR)",
                status=FindingStatus.FOUND,
                summary=", ".join(ptr_records[:5]),
                metadata={"ptr_records": ptr_records},
            )
        )
    else:
        findings.append(
            OSINTFinding(
                module="ip_recon",
                category="ip_intel",
                target=ip_str,
                source="Reverse DNS (PTR)",
                status=FindingStatus.NOT_FOUND,
                summary="Tidak ada record PTR / hostname",
                metadata={"ptr_records": []},
            )
        )

    # Geolokasi & ASN hanya untuk IP publik/global
    if ip_obj.is_global and ip_type == "public":
        async with httpx.AsyncClient(headers={"User-Agent": "LacakKali-OSINT/1.0"}) as client:
            geo_finding = await _fetch_ip_geolocation(client, ip_str)
            findings.append(geo_finding)
    else:
        findings.append(
            OSINTFinding(
                module="ip_recon",
                category="ip_intel",
                target=ip_str,
                source="IP Geolocation & ASN",
                status=FindingStatus.UNKNOWN,
                summary=f"Lookup publik dilewati karena IP bertipe '{ip_type}'",
            )
        )

    if check_ports:
        port_finding = await scan_common_ports(
            ip_str=ip_str,
            ports=ports,
            timeout=port_timeout,
        )
        findings.append(port_finding)

    return findings