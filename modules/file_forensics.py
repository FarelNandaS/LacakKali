import asyncio
import hashlib
from pathlib import Path
from typing import Any, cast

from PIL import ExifTags, Image
from pypdf import PdfReader

from core.models import FindingStatus, OSINTFinding

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".tiff", ".tif", ".bmp"}
PDF_EXTENSIONS = {".pdf"}


def _to_float(value: Any) -> float:
    """Mengonversi angka, tuple rasional (num, den), atau objek rasional menjadi float."""
    if hasattr(value, "numerator") and hasattr(value, "denominator"):
        denom = float(value.denominator)
        return float(value.numerator) / denom if denom != 0 else 0.0
    if isinstance(value, (tuple, list)) and len(value) == 2:
        num, den = _to_float(value[0]), _to_float(value[1])
        return num / den if den != 0 else 0.0
    return float(cast(float, value))


def _to_json_safe(value: Any) -> Any:
    """Memastikan nilai metadata aman untuk serialisasi JSON/CSV."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if hasattr(value, "numerator") and hasattr(value, "denominator"):
        return _to_float(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, dict):
        return {str(k): _to_json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_json_safe(item) for item in value]
    return str(value)


def compute_file_hashes(file_path: Path) -> dict[str, str]:
    """Menghitung hash MD5 dan SHA-256 file secara bertahap."""
    md5_hasher = hashlib.md5()
    sha256_hasher = hashlib.sha256()

    with file_path.open("rb") as f:
        while chunk := f.read(65536):
            md5_hasher.update(chunk)
            sha256_hasher.update(chunk)

    return {
        "md5": md5_hasher.hexdigest(),
        "sha256": sha256_hasher.hexdigest(),
    }


def parse_gps_coordinates(
    gps_data: dict[str, Any],
    ref_data: dict[str, Any] | None = None,
) -> tuple[float, float] | None:
    """
    Mengonversi data GPS EXIF (DMS + ref N/S/E/W) menjadi (latitude, longitude) desimal.
    Mendukung pemanggilan dengan satu dict gabungan atau terpisah dengan ref_data.
    """
    if not isinstance(gps_data, dict):
        return None

    merged: dict[str, Any] = dict(gps_data)
    if isinstance(ref_data, dict):
        merged.update(ref_data)

    lat_dms = merged.get("GPSLatitude")
    lon_dms = merged.get("GPSLongitude")
    lat_ref = str(merged.get("GPSLatitudeRef", "")).strip().upper()
    lon_ref = str(merged.get("GPSLongitudeRef", "")).strip().upper()

    if not lat_dms or not lon_dms or not lat_ref or not lon_ref:
        return None
    if len(lat_dms) < 3 or len(lon_dms) < 3:
        return None
    if lat_ref not in {"N", "S"} or lon_ref not in {"E", "W"}:
        return None

    try:
        lat_deg = _to_float(lat_dms[0])
        lat_min = _to_float(lat_dms[1])
        lat_sec = _to_float(lat_dms[2])

        lon_deg = _to_float(lon_dms[0])
        lon_min = _to_float(lon_dms[1])
        lon_sec = _to_float(lon_dms[2])

        latitude = lat_deg + (lat_min / 60.0) + (lat_sec / 3600.0)
        longitude = lon_deg + (lon_min / 60.0) + (lon_sec / 3600.0)

        if lat_ref == "S":
            latitude = -latitude
        if lon_ref == "W":
            longitude = -longitude

        return (round(latitude, 6), round(longitude, 6))
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def extract_image_metadata(file_path: Path) -> dict[str, Any]:
    """Mengekstrak dimensi, format, tag EXIF, dan koordinat GPS dari file gambar."""
    with Image.open(file_path) as img:
        width, height = img.size
        img_format = img.format
        exif_obj = img.getexif()

        exif_tags: dict[str, Any] = {}
        gps_info_raw: dict[str, Any] = {}

        if exif_obj:
            for tag_id, raw_val in exif_obj.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                if tag_name == "GPSInfo":
                    try:
                        gps_ifd = exif_obj.get_ifd(ExifTags.IFD.GPSInfo)
                    except Exception:
                        gps_ifd = raw_val
                    if isinstance(gps_ifd, dict):
                        for gps_tag_id, gps_val in gps_ifd.items():
                            gps_tag_name = ExifTags.GPSTAGS.get(gps_tag_id, str(gps_tag_id))
                            gps_info_raw[gps_tag_name] = _to_json_safe(gps_val)
                else:
                    exif_tags[tag_name] = _to_json_safe(raw_val)

        metadata: dict[str, Any] = {
            "width": width,
            "height": height,
            "format": img_format,
            "exif": exif_tags,
        }

        if gps_info_raw:
            metadata["gps"] = gps_info_raw

        coords = parse_gps_coordinates(gps_info_raw)
        if coords is not None:
            lat, lon = coords
            metadata["gps_decimal"] = coords
            metadata["maps_url"] = f"https://www.google.com/maps?q={lat},{lon}"

        return metadata


def extract_pdf_metadata(file_path: Path) -> dict[str, Any]:
    """Mengekstrak jumlah halaman dan metadata dokumen dari file PDF."""
    reader = PdfReader(str(file_path))
    raw_doc_info = reader.metadata or {}

    doc_info: dict[str, Any] = {}
    for key, val in raw_doc_info.items():
        clean_key = str(key).lstrip("/").lower()
        doc_info[clean_key] = _to_json_safe(val)

    result: dict[str, Any] = {
        "pages": len(reader.pages),
        "document_info": doc_info,
    }

    for field in ("title", "author", "subject", "creator", "producer", "creationdate", "moddate"):
        if field in doc_info:
            result[field] = doc_info[field]

    return result


def _inspect_file_sync(file_path: Path) -> list[OSINTFinding]:
    target_str = str(file_path)
    file_size = file_path.stat().st_size
    ext = file_path.suffix.lower()

    hashes = compute_file_hashes(file_path)
    findings: list[OSINTFinding] = [
        OSINTFinding(
            module="file_forensics",
            category="file_forensics",
            target=target_str,
            source="File Integrity & Hash",
            status=FindingStatus.FOUND,
            summary=f"Size: {file_size} bytes | SHA256: {hashes['sha256'][:16]}...",
            metadata={
                "file_name": file_path.name,
                "extension": ext or "(none)",
                "size_bytes": file_size,
                **hashes,
            },
        )
    ]

    if ext in IMAGE_EXTENSIONS:
        try:
            img_meta = extract_image_metadata(file_path)
            gps_decimal = img_meta.get("gps_decimal")
            summary = f"{img_meta['width']}x{img_meta['height']} ({img_meta.get('format') or ext})"
            if gps_decimal:
                summary += f" | GPS: {gps_decimal[0]}, {gps_decimal[1]}"

            findings.append(
                OSINTFinding(
                    module="file_forensics",
                    category="file_forensics",
                    target=target_str,
                    source="Image EXIF / Forensics",
                    status=FindingStatus.FOUND,
                    url=img_meta.get("maps_url"),
                    summary=summary,
                    metadata=img_meta,
                )
            )
        except Exception as exc:
            findings.append(
                OSINTFinding(
                    module="file_forensics",
                    category="file_forensics",
                    target=target_str,
                    source="Image EXIF / Forensics",
                    status=FindingStatus.ERROR,
                    summary=f"Gagal mengekstrak metadata gambar: {type(exc).__name__}",
                )
            )

    elif ext in PDF_EXTENSIONS:
        try:
            pdf_meta = extract_pdf_metadata(file_path)
            author = pdf_meta.get("author") or "-"
            title = pdf_meta.get("title") or "-"
            findings.append(
                OSINTFinding(
                    module="file_forensics",
                    category="file_forensics",
                    target=target_str,
                    source="PDF Metadata",
                    status=FindingStatus.FOUND,
                    summary=f"Halaman: {pdf_meta['pages']} | Author: {author} | Title: {title}",
                    metadata=pdf_meta,
                )
            )
        except Exception as exc:
            findings.append(
                OSINTFinding(
                    module="file_forensics",
                    category="file_forensics",
                    target=target_str,
                    source="PDF Metadata",
                    status=FindingStatus.ERROR,
                    summary=f"Gagal membaca metadata PDF: {type(exc).__name__}",
                )
            )

    else:
        findings.append(
            OSINTFinding(
                module="file_forensics",
                category="file_forensics",
                target=target_str,
                source="Format Parser",
                status=FindingStatus.UNKNOWN,
                summary=f"Ekstensi '{ext or 'tanpa ekstensi'}' belum memiliki parser metadata khusus; hash tetap dihitung",
            )
        )

    return findings


async def scan_file(raw_path: str) -> list[OSINTFinding]:
    """Entry point asinkron untuk menganalisis file lokal."""
    cleaned = raw_path.strip().strip('"').strip("'")
    if not cleaned:
        return [
            OSINTFinding(
                module="file_forensics",
                category="file_forensics",
                target=raw_path,
                source="Input Validator",
                status=FindingStatus.ERROR,
                summary="Path file tidak boleh kosong",
            )
        ]

    file_path = Path(cleaned)
    if not file_path.exists() or not file_path.is_file():
        return [
            OSINTFinding(
                module="file_forensics",
                category="file_forensics",
                target=cleaned,
                source="File System",
                status=FindingStatus.ERROR,
                summary="File tidak ditemukan atau bukan file yang valid",
            )
        ]

    return await asyncio.to_thread(_inspect_file_sync, file_path)