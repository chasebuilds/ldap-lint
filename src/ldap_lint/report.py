"""Render a report dictionary as text, JSON, CSV or a single-file HTML page."""

from __future__ import annotations

import csv
import io
import json

from .html_template import TEMPLATE

CSV_FIELDS = ["id", "check", "severity", "title", "sam", "kind", "dn", "evidence", "fix"]


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def to_csv(report: dict) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_FIELDS, lineterminator="\n", extrasaction="ignore")
    writer.writeheader()
    for f in report["findings"]:
        writer.writerow(f)
    return buf.getvalue()


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def to_text(report: dict) -> str:
    lines = [
        f"ldap-lint {report['version']}  as of {report['as_of']}",
        f"inputs: {', '.join(report['inputs']) or '(none)'}",
        "objects: " + ", ".join(f"{k} {v}" for k, v in report["objects"].items()),
        "findings: " + ", ".join(f"{k} {v}" for k, v in report["severity_counts"].items()),
        "",
    ]
    current = None
    for f in report["findings"]:
        if f["severity"] != current:
            current = f["severity"]
            lines.append(f"== {current.upper()} ==")
        lines.append(f"[{f['id']}] {f['title']}: {f['sam']} ({f['kind']})")
        lines.append(f"    evidence: {f['evidence']}")
        lines.append(f"    fix: {f['fix']}")
    if report["findings"]:
        lines.append("")
    lines.append("Privileged groups (effective accounts):")
    for g in report["privileged_groups"]:
        lines.append(f"  {g['group']}: {_n(g['effective_accounts'], 'account')}, {_n(g['direct'], 'direct member')}")
        for m in g["members"]:
            if m["kind"] in ("user", "computer", "gmsa"):
                state = "" if m["enabled"] else " [disabled]"
                lines.append(f"    - {' > '.join(m['path'])}{state}")
    if report["warnings"]:
        lines.append("")
        lines.append(f"Warnings ({len(report['warnings'])}):")
        lines.extend(f"  {w}" for w in report["warnings"])
    return "\n".join(lines) + "\n"


def to_html(report: dict) -> str:
    data = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
    # Keep the JSON inert inside <script>: no closing tags or HTML comments can form.
    data = data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return TEMPLATE.replace("/*__DATA__*/null", data)


RENDERERS = {"text": to_text, "json": to_json, "csv": to_csv, "html": to_html}
