import asyncio
import re
from pathlib import Path
from typing import Any

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, number_type, timezone

from core.models import FindingStatus, OSINTFinding


def normalize_phone_input(
    raw_phone: str, default_region: str = "ID"
) -> tuple[phonenumbers.PhoneNumber | None, str]:
    """
    Membersihkan spasi/tanda baca dan mem-parsing nomor telepon ke objek PhoneNumber.
    Mengembalikan (parsed_number_or_none, normalized_str).
    """
    cleaned = re.sub(r"[^\d+]", "", raw_phone.strip())
    if not cleaned:
        return None, ""

    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]

    try:
        region = None if cleaned.startswith("+") else default_region
        parsed = phonenumbers.parse(cleaned, region)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        return parsed, e164
    except phonenumbers.NumberParseException:
        return None, cleaned


def _number_type_label(num_type: int) -> str:
    mapping = {
        PhoneNumberType.MOBILE: "Mobile",
        PhoneNumberType.FIXED_LINE: "Fixed Line",
        PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
        PhoneNumberType.TOLL_FREE: "Toll Free",
        PhoneNumberType.PREMIUM_RATE: "Premium Rate",
        PhoneNumberType.VOIP: "VoIP",
        PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
        PhoneNumberType.PAGER: "Pager",
        PhoneNumberType.UAN: "UAN",
        PhoneNumberType.UNKNOWN: "Unknown",
    }
    return mapping.get(num_type, "Unknown")


def build_number_variants(parsed: phonenumbers.PhoneNumber) -> list[str]:
    """Menghasilkan daftar variasi format nomor untuk pencarian teks/dokumen."""
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    digits_no_plus = e164.lstrip("+")
    national_compact = re.sub(r"[\s()-]", "", national)

    variants = [e164, digits_no_plus, national_compact, national, intl]
    return list(dict.fromkeys(v for v in variants if v))


def _analyze_phone_sync(raw_phone: str, default_region: str = "ID") -> list[OSINTFinding]:
    parsed, normalized = normalize_phone_input(raw_phone, default_region=default_region)
    target_label = normalized or raw_phone.strip()

    if parsed is None:
        return [
            OSINTFinding(
                module="phone_recon",
                category="phone_intel",
                target=target_label,
                source="Phone Parser",
                status=FindingStatus.ERROR,
                summary="Format nomor telepon tidak dapat diparse",
            )
        ]

    is_possible = phonenumbers.is_possible_number(parsed)
    is_valid = phonenumbers.is_valid_number(parsed)

    if not is_possible or not is_valid:
        return [
            OSINTFinding(
                module="phone_recon",
                category="phone_intel",
                target=target_label,
                source="Number Validation",
                status=FindingStatus.NOT_FOUND,
                summary="Nomor telepon tidak valid menurut aturan penomoran internasional",
                metadata={
                    "raw_input": raw_phone,
                    "is_possible": is_possible,
                    "is_valid": is_valid,
                    "country_code": parsed.country_code,
                },
            )
        ]

    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    intl_fmt = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national_fmt = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    rfc3966_fmt = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966)

    region_iso = phonenumbers.region_code_for_number(parsed) or "-"
    location_desc = (
        geocoder.description_for_number(parsed, "id")
        or geocoder.description_for_number(parsed, "en")
        or "-"
    )
    operator_name = carrier.name_for_number(parsed, "en") or "-"
    ntype = _number_type_label(number_type(parsed))
    tz_list = list(timezone.time_zones_for_number(parsed))
    variants = build_number_variants(parsed)

    metadata: dict[str, Any] = {
        "e164": e164,
        "international": intl_fmt,
        "national": national_fmt,
        "rfc3966": rfc3966_fmt,
        "region_iso": region_iso,
        "country_code": parsed.country_code,
        "national_number": parsed.national_number,
        "location": location_desc,
        "carrier": operator_name,
        "number_type": ntype,
        "timezones": tz_list,
        "variants": variants,
    }

    return [
        OSINTFinding(
            module="phone_recon",
            category="phone_intel",
            target=e164,
            source="Phone Metadata & Carrier",
            status=FindingStatus.FOUND,
            summary=f"{intl_fmt} | {location_desc} ({region_iso}) | {operator_name} ({ntype})",
            metadata=metadata,
        ),
        OSINTFinding(
            module="phone_recon",
            category="phone_intel",
            target=e164,
            source="Timezone & Number Variants",
            status=FindingStatus.FOUND,
            summary=f"TZ: {', '.join(tz_list) if tz_list else '-'} | Varian: {', '.join(variants)}",
            metadata={
                "timezones": tz_list,
                "variants": variants,
                "rfc3966": rfc3966_fmt,
            },
        ),
    ]


async def scan_phone_number(
    raw_phone: str, default_region: str = "ID"
) -> list[OSINTFinding]:
    """Entry point asinkron untuk menganalisis satu nomor telepon."""
    if not raw_phone or not raw_phone.strip():
        return [
            OSINTFinding(
                module="phone_recon",
                category="phone_intel",
                target=raw_phone,
                source="Input Validator",
                status=FindingStatus.ERROR,
                summary="Nomor telepon tidak boleh kosong",
            )
        ]

    return await asyncio.to_thread(_analyze_phone_sync, raw_phone, default_region)


async def scan_phone_file(
    file_path: str | Path, default_region: str = "ID"
) -> list[OSINTFinding]:
    """
    Membaca daftar nomor telepon dari file teks (satu nomor per baris, mengabaikan baris kosong & '#')
    lalu memprosesnya secara paralel.
    """
    path = Path(file_path.strip().strip('"').strip("'") if isinstance(file_path, str) else file_path)
    if not path.exists() or not path.is_file():
        return [
            OSINTFinding(
                module="phone_recon",
                category="phone_intel",
                target=str(path),
                source="Batch File Reader",
                status=FindingStatus.ERROR,
                summary=f"File daftar nomor tidak ditemukan: {path}",
            )
        ]

    lines = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    if not lines:
        return [
            OSINTFinding(
                module="phone_recon",
                category="phone_intel",
                target=str(path),
                source="Batch File Reader",
                status=FindingStatus.NOT_FOUND,
                summary="Tidak ada nomor telepon valid pada file input",
            )
        ]

    tasks = [scan_phone_number(num, default_region=default_region) for num in lines]
    grouped_results = await asyncio.gather(*tasks)

    flattened: list[OSINTFinding] = []
    for item_list in grouped_results:
        flattened.extend(item_list)
    return flattened