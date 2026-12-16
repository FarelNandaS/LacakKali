import asyncio
import hashlib
import mimetypes
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import FindingStatus, OSINTFinding

try:
    from PIL import ExifTags, Image
except ImportError:
    Image = None
    ExifTags = None


def _human_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{size:.2f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{num_bytes} B"


def _fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _compute_hashes_sync(file_path: Path) -> dict[str, str]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with file_path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def _extract_image_metadata(file_path: Path) -> dict[str, Any]:
    if Image is None:
        return {"available": False, "reason": "Pillow belum terpasang"}

    info: dict[str, Any] = {"available": True}
    with Image.open(file_path) as img:
        info["format"] = img.format
        info["mode"] = img.mode
        info["width"], info["height"] = img.size
        if img.info:
            info["info_keys"] = {
                str(k): str(v)
                for k, v in img.info.items()
                if k != "exif" and not isinstance(v, (bytes, bytearray))
            }

        exif_data: dict[str, Any] = {}
        raw_exif = img.getexif()
        if raw_exif and ExifTags is not None:
            tag_map = ExifTags.TAGS
            for tag_id, val in raw_exif.items():
                tag_name = tag_map.get(tag_id, str(tag_id))
                if isinstance(val, bytes):
                    val = val.decode("utf-8", errors="replace").strip("\x00")
                elif isinstance(val, dict):
                    val = {str(k): str(v) for k, v in val.items()}
                exif_data[str(tag_name)] = val

            gps_ifd = raw_exif.get_ifd(ExifTags.IFD.GPSInfo)
            if gps_ifd:
                gps_parsed: dict[str, Any] = {}
                gps_tags = ExifTags.GPSTAGS
                for g_id, g_val in gps_ifd.items():
                    gps_parsed[gps_tags.get(g_id, str(g_id))] = str(g_val)
                exif_data["GPSInfo"] = gps_parsed

        info["exif"] = exif_data
    return info


def _format_exif_for_summary(img_meta: dict[str, Any]) -> str:
    parts: list[str] = []
    if img_meta.get("format") or (img_meta.get("width") and img_meta.get("height")):
        dims = f"{img_meta.get('width')}x{img_meta.get('height')}" if img_meta.get("width") else "-"
        parts.append(f"Format={img_meta.get('format') or '-'}, Dim={dims}, Mode={img_meta.get('mode') or '-'}")

    exif_dict: dict[str, Any] = img_meta.get("exif") or {}
    for k, v in exif_dict.items():
        if k == "GPSInfo" and isinstance(v, dict):
            gps_str = ", ".join(f"{gk}={gv}" for gk, gv in v.items())
            parts.append(f"GPS({gps_str})")
        else:
            parts.append(f"{k}={v}")

    info_keys: dict[str, Any] = img_meta.get("info_keys") or {}
    if info_keys:
        info_str = ", ".join(f"{ik}={iv}" for ik, iv in list(info_keys.items())[:8])
        parts.append(f"Info({info_str})")

    return " | ".join(parts) if parts else "Tidak ada metadata EXIF/info tambahan"


def _extract_zip_metadata(file_path: Path) -> dict[str, Any]:
    if not zipfile.is_zipfile(file_path):
        return {"available": False, "reason": "Bukan arsip ZIP valid"}

    with zipfile.ZipFile(file_path, "r") as zf:
        entries = []
        for item in zf.infolist()[:30]:
            entries.append(
                {
                    "filename": item.filename,
                    "compress_size": item.compress_size,
                    "file_size": item.file_size,
                    "modified": (
                        f"{item.date_time[0]:04d}-{item.date_time[1]:02d}-{item.date_time[2]:02d} "
                        f"{item.date_time[3]:02d}:{item.date_time[4]:02d}:{item.date_time[5]:02d}"
                    ),
                }
            )
        return {
            "available": True,
            "entry_count": len(zf.infolist()),
            "entries_preview": entries,
        }


def _analyze_file_sync(file_path: Path) -> list[OSINTFinding]:
    stat = file_path.stat()
    mime_type, _ = mimetypes.guess_type(str(file_path))
    ext = file_path.suffix.lower()
    hashes = _compute_hashes_sync(file_path)

    base_meta: dict[str, Any] = {
        "filename": file_path.name,
        "extension": ext or "(none)",
        "size_bytes": stat.st_size,
        "size_human": _human_size(stat.st_size),
        "mime_type": mime_type or "application/octet-stream",
        "modified_utc": _fmt_ts(stat.st_mtime),
        "created_utc": _fmt_ts(stat.st_ctime),
        **hashes,
    }

    findings: list[OSINTFinding] = [
        OSINTFinding(
            module="file_forensics",
            category="file_meta",
            target=str(file_path),
            source="File Identity",
            status=FindingStatus.FOUND,
            summary=(
                f"Name={file_path.name} | Ext={ext or '(none)'} | "
                f"MIME={base_meta['mime_type']} | Size={_human_size(stat.st_size)} ({stat.st_size} B) | "
                f"Modified={base_meta['modified_utc']} | Created={base_meta['created_utc']}"
            ),
            metadata=base_meta,
        ),
        OSINTFinding(
            module="file_forensics",
            category="file_meta",
            target=str(file_path),
            source="File Hashes",
            status=FindingStatus.FOUND,
            summary=(
                f"MD5={hashes['md5']} | "
                f"SHA1={hashes['sha1']} | "
                f"SHA256={hashes['sha256']}"
            ),
            metadata=hashes,
        ),
    ]

    try:
        if ext in {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".bmp", ".gif"}:
            img_meta = _extract_image_metadata(file_path)
            findings.append(
                OSINTFinding(
                    module="file_forensics",
                    category="file_meta",
                    target=str(file_path),
                    source="Image & EXIF Metadata",
                    status=FindingStatus.FOUND if img_meta.get("available") else FindingStatus.UNKNOWN,
                    summary=(
                        _format_exif_for_summary(img_meta)
                        if img_meta.get("available")
                        else str(img_meta.get("reason", "Metadata gambar tidak tersedia"))
                    ),
                    metadata=img_meta,
                )
            )
        elif ext in {".zip", ".docx", ".xlsx", ".pptx", ".apk", ".jar"}:
            zip_meta = _extract_zip_metadata(file_path)
            entries = zip_meta.get("entries_preview") or []
            entry_names = ", ".join(e["filename"] for e in entries[:10])
            extra = f" (preview: {entry_names})" if entry_names else ""
            findings.append(
                OSINTFinding(
                    module="file_forensics",
                    category="file_meta",
                    target=str(file_path),
                    source="Archive / OOXML Structure",
                    status=FindingStatus.FOUND if zip_meta.get("available") else FindingStatus.NOT_FOUND,
                    summary=f"Entries={zip_meta.get('entry_count', 0)}{extra}",
                    metadata=zip_meta,
                )
            )
    except Exception as exc:
        findings.append(
            OSINTFinding(
                module="file_forensics",
                category="file_meta",
                target=str(file_path),
                source="Format Metadata Parser",
                status=FindingStatus.ERROR,
                summary=f"Gagal mengekstrak metadata khusus ({ext}): {type(exc).__name__}",
            )
        )

    return findings


async def scan_file(raw_path: str) -> list[OSINTFinding]:
    """Entry point asinkron untuk forensik & metadata sebuah file."""
    cleaned = raw_path.strip().strip('"').strip("'")
    path = Path(cleaned)

    if not cleaned or not path.exists() or not path.is_file():
        return [
            OSINTFinding(
                module="file_forensics",
                category="file_meta",
                target=cleaned or raw_path,
                source="File Validator",
                status=FindingStatus.ERROR,
                summary="File tidak ditemukan atau bukan file reguler",
            )
        ]

    resolved = path.resolve()
    return await asyncio.to_thread(_analyze_file_sync, resolved)