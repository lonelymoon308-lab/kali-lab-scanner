import csv
import html
import json
from pathlib import Path


def write_json(report: dict, path: Path) -> None:
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_csv(report: dict, path: Path) -> None:
    fields = ["address", "port", "protocol", "state", "service", "banner"]
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for item in report["open_ports"]:
            writer.writerow({field: item.get(field) or "" for field in fields})


def write_markdown(report: dict, path: Path) -> None:
    lines = [
        "# Lab Port Scan Report",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Scan type: `{report['scan_type']}`",
        f"- Targets: {', '.join(report['scope'])}",
        f"- Duration: {report['duration_seconds']} seconds",
        f"- Open ports: {report['summary']['open_count']}",
        "",
        "| Address | Port | Protocol | Service | Banner |",
        "|---|---:|---|---|---|",
    ]
    for item in report["open_ports"]:
        lines.append(
            "| {address} | {port} | {protocol} | {service} | {banner} |".format(
                address=item["address"],
                port=item["port"],
                protocol=item["protocol"],
                service=item["service"] or "-",
                banner=(item["banner"] or "-").replace("|", "\\|").replace("\n", " "),
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_html(report: dict, path: Path) -> None:
    rows = []
    for item in report["open_ports"]:
        rows.append(
            "<tr>"
            f"<td>{html.escape(item['address'])}</td>"
            f"<td>{item['port']}</td>"
            f"<td>{html.escape(item['protocol'])}</td>"
            f"<td>{html.escape(item['service'] or '-')}</td>"
            f"<td>{html.escape(item['banner'] or '-')}</td>"
            "</tr>"
        )
    content = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Lab Port Scan Report</title>
<style>body{{font-family:system-ui;margin:2rem}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:.5rem;text-align:left}}</style>
</head><body>
<h1>Lab Port Scan Report</h1>
<p>Generated: {html.escape(report['generated_at'])}</p>
<p>Open ports: {report['summary']['open_count']}</p>
<table><thead><tr><th>Address</th><th>Port</th><th>Protocol</th><th>Service</th><th>Banner</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></body></html>
"""
    path.write_text(content, encoding="utf-8")
