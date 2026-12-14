import csv
import json
from datetime import datetime
from pathlib import Path

from core.models import OSINTFinding


def export_findings(
    findings: list[OSINTFinding],
    fmt: str,
    prefix: str = "lacak",
    output_dir: str | Path = "exports",
) -> Path:
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_prefix = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in prefix)
    ext = fmt.lower().strip(".")
    file_path = out_path / f"{safe_prefix}_{timestamp}.{ext}"

    if ext == "json":
        payload = [item.model_dump() for item in findings]
        file_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    elif ext == "csv":
        fieldnames = [
            "module",
            "category",
            "target",
            "source",
            "status",
            "url",
            "title",
            "summary",
            "metadata",
            "timestamp",
        ]
        with file_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for item in findings:
                row = item.model_dump()
                row["status"] = item.status.value
                row["metadata"] = json.dumps(row["metadata"], ensure_ascii=False)
                writer.writerow(row)
    else:
        raise ValueError(f"Format export tidak didukung: {fmt}")

    return file_path