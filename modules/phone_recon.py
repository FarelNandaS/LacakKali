import asyncio
import re
from typing import Any

import phonenumbers
from phonenumbers import carrier, geocoder, number_type, PhoneNumberType

from core.models import FindingStatus, OSINTFinding


def normalize_phone_input(raw_phone: str, default_region: str = "ID") -> tuple[phonenumbers.PhoneNumber | None, str]:
    """
    Membersihkan spasi/tanda baca dan mem-parsing nomor telepon ke objek PhoneNumber.
    Mengembalikan (parsed_number_or_none, normalized_str).
    """
    cleaned = re.sub(r"[^\d+]", "", raw_phone.strip())
    if not cleaned:
        return None, ""

    # Jika diawali '00', ubah ke '+' sesuai standar internasional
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
                summary="Nomor telepon tidak valid atau tidak aktif menurut aturan penomoran",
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

    location_desc = geocoder.description_for_number(parsed, "id") or geocoder.description_for_number(parsed, "en") or "-"
    operator_name = carrier.name_for_number(parsed, "en") or "-"
    ntype = _number_type_label(number_type(parsed))

    metadata: dict[str, Any] = {
        "e164": e164,
        "international": intl_fmt,
        "national": national_fmt,
        "country_code": parsed.country_code,
        "national_number": parsed.national_number,
        "location": location_desc,
        "carrier": operator_name,
        "number_type": ntype,
        "is_valid": is_valid,
    }

    return [
        OSINTFinding(
            module="phone_recon",
            category="phone_intel",
            target=e164,
            source="Phone Metadata & Carrier",
            status=FindingStatus.FOUND,
            summary=f"{intl_fmt} | {location_desc} | {operator_name} ({ntype})",
            metadata=metadata,
        )
    ]


async def scan_phone_number(raw_phone: str, default_region: str = "ID") -> list[OSINTFinding]:
    """Entry point asinkron untuk analisis nomor telepon."""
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