import csv
import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from core.models import FindingStatus, OSINTFinding

DEFAULT_EXPORT_DIR = Path("exports")


def _sanitize_filename_part(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    return cleaned.strip("._") or "report"


def _is_safe_http_url(url: str | None) -> bool:
    if not url:
        return False
    try:
        parsed = urlparse(url.strip())
        return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)
    except ValueError:
        return False


def _status_badge_class(status: FindingStatus) -> str:
    mapping = {
        FindingStatus.FOUND: "badge-found",
        FindingStatus.NOT_FOUND: "badge-not-found",
        FindingStatus.UNKNOWN: "badge-unknown",
        FindingStatus.ERROR: "badge-error",
    }
    return mapping.get(status, "badge-unknown")


def build_html_report(
    findings: list[OSINTFinding],
    report_title: str = "LacakKali OSINT Report",
) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total_count = len(findings)
    found_count = sum(1 for item in findings if item.status == FindingStatus.FOUND)
    not_found_count = sum(1 for item in findings if item.status == FindingStatus.NOT_FOUND)
    issue_count = sum(
        1 for item in findings if item.status in {FindingStatus.UNKNOWN, FindingStatus.ERROR}
    )

    rows_html: list[str] = []
    for idx, item in enumerate(findings, start=1):
        badge_cls = _status_badge_class(item.status)
        status_text = html.escape(item.status.value)
        source_text = html.escape(item.source or "-")
        target_text = html.escape(item.target or "-")
        summary_raw = item.summary or item.title or "-"
        summary_text = html.escape(summary_raw)

        if _is_safe_http_url(item.url):
            safe_url = html.escape((item.url or "").strip(), quote=True)
            url_cell = f'<a href="{safe_url}" target="_blank" rel="noopener noreferrer">{safe_url}</a>'
        else:
            url_cell = f'<span class="muted">{target_text}</span>'

        meta_json = ""
        if item.metadata:
            serialized_meta = json.dumps(item.metadata, ensure_ascii=False, indent=2, default=str)
            meta_json = f"<pre>{html.escape(serialized_meta)}</pre>"

        detail_block = f"<div>{summary_text}</div>{meta_json}"

        rows_html.append(
            f"""
            <tr>
              <td class="num">{idx}</td>
              <td><strong>{source_text}</strong><div class="muted small">{html.escape(item.module)}</div></td>
              <td><span class="badge {badge_cls}">{status_text}</span></td>
              <td class="target-col"><div><strong>Target:</strong> {target_text}</div><div class="url-line">{url_cell}</div></td>
              <td class="detail-col">{detail_block}</td>
            </tr>
            """
        )

    table_body = "\n".join(rows_html) if rows_html else (
        '<tr><td colspan="5" class="empty">Tidak ada temuan (findings) untuk ditampilkan.</td></tr>'
    )

    safe_title = html.escape(report_title)

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_title}</title>
  <style>
    :root {{
      --bg: #0f1412;
      --panel: #161e1a;
      --panel-2: #1c2621;
      --border: #2b3a32;
      --text: #e6efe9;
      --muted: #95a89e;
      --accent: #588157;
      --found: #2ecc71;
      --not-found: #e74c3c;
      --unknown: #f1c40f;
      --error: #e67e22;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 24px;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{
      max-width: 1200px;
      margin: 0 auto;
    }}
    .header {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-left: 5px solid var(--accent);
      border-radius: 10px;
      padding: 20px 24px;
      margin-bottom: 20px;
    }}
    .header h1 {{
      margin: 0 0 6px;
      font-size: 1.5rem;
    }}
    .meta-line {{
      color: var(--muted);
      font-size: 0.9rem;
    }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .stat-card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .stat-label {{
      color: var(--muted);
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    .stat-value {{
      font-size: 1.4rem;
      font-weight: 700;
      margin-top: 4px;
    }}
    .table-wrap {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow-x: auto;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.9rem;
    }}
    th, td {{
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
      text-align: left;
    }}
    th {{
      background: var(--panel-2);
      color: var(--muted);
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    tr:last-child td {{ border-bottom: none; }}
    .num {{ width: 52px; color: var(--muted); }}
    .target-col {{ max-width: 280px; word-break: break-word; }}
    .url-line {{ margin-top: 4px; font-size: 0.85rem; }}
    .detail-col {{ min-width: 260px; }}
    .muted {{ color: var(--muted); }}
    .small {{ font-size: 0.78rem; }}
    .empty {{ text-align: center; padding: 28px; color: var(--muted); }}
    a {{ color: #7bc47f; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    pre {{
      margin: 8px 0 0;
      padding: 8px 10px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      font-size: 0.78rem;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .badge {{
      display: inline-block;
      padding: 3px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
    }}
    .badge-found {{ background: rgba(46, 204, 113, 0.16); color: var(--found); }}
    .badge-not-found {{ background: rgba(231, 76, 60, 0.16); color: var(--not-found); }}
    .badge-unknown {{ background: rgba(241, 196, 15, 0.16); color: var(--unknown); }}
    .badge-error {{ background: rgba(230, 126, 34, 0.16); color: var(--error); }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>{safe_title}</h1>
      <div class="meta-line">Dibuat pada: {html.escape(generated_at)} &bull; Toolkit: LacakKali</div>
    </div>

    <div class="stats">
      <div class="stat-card">
        <div class="stat-label">Total Item</div>
        <div class="stat-value">{total_count}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Found</div>
        <div class="stat-value" style="color: var(--found);">{found_count}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Not Found</div>
        <div class="stat-value" style="color: var(--not-found);">{not_found_count}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Unknown / Error</div>
        <div class="stat-value" style="color: var(--unknown);">{issue_count}</div>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Source</th>
            <th>Status</th>
            <th>Target &amp; URL</th>
            <th>Detail &amp; Metadata</th>
          </tr>
        </thead>
        <tbody>
          {table_body}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""


def export_findings(
    findings: list[OSINTFinding],
    fmt: str = "json",
    prefix: str = "lacakkali",
    output_dir: str | Path = DEFAULT_EXPORT_DIR,
) -> Path:
    fmt_clean = fmt.strip().lower()
    if fmt_clean not in {"json", "csv", "html"}:
        raise ValueError(f"Format export tidak didukung: '{fmt}'. Gunakan 'json', 'csv', atau 'html'.")

    export_path = Path(output_dir)
    export_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_prefix = _sanitize_filename_part(prefix)
    target_file = export_path / f"{safe_prefix}_{timestamp}.{fmt_clean}"

    if fmt_clean == "json":
        payload = [item.model_dump(mode="json") if hasattr(item, "model_dump") else dict(item) for item in findings]
        target_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str), encoding="utf-8")

    elif fmt_clean == "csv":
        fieldnames = ["module", "category", "target", "source", "status", "url", "title", "summary", "metadata"]
        with target_file.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for item in findings:
                row = item.model_dump(mode="json") if hasattr(item, "model_dump") else dict(item)
                row["status"] = item.status.value if hasattr(item.status, "value") else row.get("status")
                row["metadata"] = json.dumps(row.get("metadata") or {}, ensure_ascii=False, default=str)
                writer.writerow({k: row.get(k, "") for k in fieldnames})

    elif fmt_clean == "html":
        html_content = build_html_report(findings, report_title=f"LacakKali Report — {prefix}")
        target_file.write_text(html_content, encoding="utf-8")

    return target_file