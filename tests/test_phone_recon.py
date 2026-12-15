from unittest.mock import patch
import pytest

from core.models import FindingStatus
from modules.phone_recon import (
    normalize_phone_input,
    scan_phone_number,
)


@pytest.mark.parametrize(
    ("raw", "default_region", "expected_e164", "is_parsed"),
    [
        ("081234567890", "ID", "+6281234567890", True),
        ("+62 812-3456-7890", "ID", "+6281234567890", True),
        ("006281234567890", "ID", "+6281234567890", True),
        ("+1 (415) 555-0199", "ID", "+14155550199", True),
        ("", "ID", "", False),
    ],
)
def test_normalize_phone_input(raw: str, default_region: str, expected_e164: str, is_parsed: bool):
    parsed, normalized = normalize_phone_input(raw, default_region=default_region)
    if is_parsed:
        assert parsed is not None
        assert normalized == expected_e164
    else:
        assert parsed is None
        assert normalized == expected_e164


@pytest.mark.asyncio
async def test_scan_phone_number_empty_and_invalid():
    empty_res = await scan_phone_number("   ")
    assert len(empty_res) == 1
    assert empty_res[0].status == FindingStatus.ERROR

    invalid_res = await scan_phone_number("08123")
    assert len(invalid_res) == 1
    assert invalid_res[0].status == FindingStatus.NOT_FOUND
    assert invalid_res[0].metadata.get("is_valid") is False


@pytest.mark.asyncio
async def test_scan_phone_number_valid_metadata():
    with (
        patch("modules.phone_recon.geocoder.description_for_number", return_value="Indonesia"),
        patch("modules.phone_recon.carrier.name_for_number", return_value="Telkomsel"),
    ):
        results = await scan_phone_number("081234567890", default_region="ID")

    assert len(results) == 1
    finding = results[0]
    assert finding.module == "phone_recon"
    assert finding.target == "+6281234567890"
    assert finding.status == FindingStatus.FOUND
    assert finding.metadata["e164"] == "+6281234567890"
    assert finding.metadata["country_code"] == 62
    assert finding.metadata["location"] == "Indonesia"
    assert finding.metadata["carrier"] == "Telkomsel"
    assert "Telkomsel" in (finding.summary or "")