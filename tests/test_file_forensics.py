import hashlib
from pathlib import Path
from unittest.mock import patch
import pytest
from PIL import Image
from pypdf import PdfWriter

from core.models import FindingStatus
from modules.file_forensics import (
    compute_file_hashes,
    extract_image_metadata,
    extract_pdf_metadata,
    parse_gps_coordinates,
    scan_file,
)


def test_compute_file_hashes_matches_expected_digests(tmp_path: Path):
    sample_file = tmp_path / "sample.txt"
    payload = b"LacakKali OSINT Forensics Test\n"
    sample_file.write_bytes(payload)

    hashes = compute_file_hashes(sample_file)

    assert hashes["md5"] == hashlib.md5(payload).hexdigest()
    assert hashes["sha256"] == hashlib.sha256(payload).hexdigest()


@pytest.mark.parametrize(
    ("gps_data", "expected"),
    [
        # Contoh koordinat sekitar Surabaya (-7.2575, 112.7521)
        (
            {
                "GPSLatitude": ((7, 1), (15, 1), (27, 1)),
                "GPSLatitudeRef": "S",
                "GPSLongitude": ((112, 1), (45, 1), (756, 100)),
                "GPSLongitudeRef": "E",
            },
            (-7.2575, 112.7521),
        ),
        # Koordinat belahan utara & barat
        (
            {
                "GPSLatitude": (40.0, 45.0, 0.0),
                "GPSLatitudeRef": "N",
                "GPSLongitude": (73.0, 59.0, 0.0),
                "GPSLongitudeRef": "W",
            },
            (40.75, -73.983333),
        ),
        # Data GPS tidak lengkap
        (
            {"GPSLatitude": (7, 15, 0)},
            None,
        ),
    ],
)
def test_parse_gps_coordinates(gps_data: dict, expected: tuple[float, float] | None):
    coords = parse_gps_coordinates(gps_data)
    if expected is None:
        assert coords is None
    else:
        assert coords is not None
        assert coords[0] == pytest.approx(expected[0], abs=1e-4)
        assert coords[1] == pytest.approx(expected[1], abs=1e-4)


def test_extract_image_metadata_with_exif_and_gps(tmp_path: Path):
    img_path = tmp_path / "photo_gps.jpg"
    img = Image.new("RGB", (120, 80), color=(88, 129, 87))

    exif = img.getexif()
    # Tag EXIF standar: 271 = Make, 272 = Model, 305 = Software
    exif[271] = "TestCam"
    exif[272] = "Model X1"
    exif[305] = "LacakKali-Test"
    img.save(img_path, format="JPEG", exif=exif)

    fake_gps_coords = (-7.2575, 112.7521)
    with patch("modules.file_forensics.parse_gps_coordinates", return_value=fake_gps_coords):
        meta = extract_image_metadata(img_path)

    assert meta["width"] == 120
    assert meta["height"] == 80
    assert meta["format"] == "JPEG"
    assert meta["gps_decimal"] == fake_gps_coords
    assert "maps_url" in meta
    assert "-7.2575" in meta["maps_url"] and "112.7521" in meta["maps_url"]


def test_extract_pdf_metadata(tmp_path: Path):
    pdf_path = tmp_path / "report.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_metadata(
        {
            "/Title": "Laporan Investigasi",
            "/Author": "Farel Nanda",
            "/Creator": "PyTest Generator",
            "/Producer": "pypdf",
        }
    )
    with pdf_path.open("wb") as f:
        writer.write(f)

    meta = extract_pdf_metadata(pdf_path)

    assert meta["pages"] == 1
    assert meta.get("title") == "Laporan Investigasi" or meta.get("/Title") == "Laporan Investigasi"
    assert meta.get("author") == "Farel Nanda" or meta.get("/Author") == "Farel Nanda"


@pytest.mark.asyncio
async def test_scan_file_missing_file_returns_error():
    findings = await scan_file("D:/non_existent_path/tidak_ada_file.pdf")

    assert len(findings) == 1
    assert findings[0].status == FindingStatus.ERROR
    assert findings[0].module == "file_forensics"


@pytest.mark.asyncio
async def test_scan_file_success_for_pdf(tmp_path: Path):
    pdf_path = tmp_path / "evidence.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    writer.add_metadata({"/Author": "Analyst"})
    with pdf_path.open("wb") as f:
        writer.write(f)

    findings = await scan_file(str(pdf_path))

    assert len(findings) >= 1
    assert any(item.status == FindingStatus.FOUND for item in findings)
    hash_finding = next((item for item in findings if "sha256" in item.metadata), None)
    assert hash_finding is not None
    assert len(hash_finding.metadata["sha256"]) == 64