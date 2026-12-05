"""Load export files, build the directory, run checks, and assemble a report dictionary."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import __version__
from .checks import CHECKS, SEV_RANK, SEVERITIES, Config, Finding, Runner
from .csvload import read_csv
from .decode import decode_uac
from .ldif import ParseResult, decode_text, read_ldif
from .model import PRIVILEGED_GROUPS, ADObject, Directory, build_object


def display_path(path: str) -> str:
    """A path safe to print in shared output: relative to cwd when inside it, else the basename."""
    p = Path(path)
    try:
        rel = p.resolve().relative_to(Path.cwd().resolve())
        return rel.as_posix()
    except ValueError:
        return p.name


def sniff_format(path: str) -> str:
    ext = Path(path).suffix.lower()
    if ext in (".ldf", ".ldif"):
        return "ldif"
    if ext == ".csv":
        return "csv"
    with open(path, "rb") as fh:
        head = decode_text(fh.read(4096))
    for line in head.splitlines():
        s = line.strip().lower()
        if not s or s.startswith("#"):
            continue
        return "ldif" if s.startswith(("dn:", "version:")) else "csv"
    return "ldif"


@dataclass
class ScanResult:
    directory: Directory
    findings: list[Finding]
    config: Config
    inputs: list[str]
    warnings: list[str] = field(default_factory=list)


def load(paths: list[str]) -> tuple[list[ADObject], list[str], list[str]]:
    objects: list[ADObject] = []
    warnings: list[str] = []
    shown: list[str] = []
    for path in paths:
        name = display_path(path)
        shown.append(name)
        parsed: ParseResult = read_ldif(path, name) if sniff_format(path) == "ldif" else read_csv(path, name)
        warnings.extend(parsed.warnings)
        for entry in parsed.entries:
            obj = build_object(entry, name)
            warnings.extend(obj.warnings)
            objects.append(obj)
    return objects, warnings, shown


def scan(paths: list[str], config: Config) -> ScanResult:
    objects, warnings, shown = load(paths)
    directory = Directory(objects)
    warnings.extend(directory.warnings)
    findings = Runner(directory, config).all()
    return ScanResult(directory, findings, config, shown, warnings)


def scan_objects(objects: list[ADObject], config: Config) -> ScanResult:
    directory = Directory(objects)
    return ScanResult(directory, Runner(directory, config).all(), config, [], list(directory.warnings))


def _date(dt) -> str | None:
    return dt.strftime("%Y-%m-%d") if dt else None


def privileged_tree(d: Directory) -> list[dict]:
    order = {k: i for i, k in enumerate(PRIVILEGED_GROUPS)}
    tree = []
    for gndn, key in sorted(d.privileged.items(), key=lambda kv: (order[kv[1]], kv[0])):
        members = []
        for mndn, m in sorted(d.effective_members(gndn).items(), key=lambda kv: (len(kv[1].path), kv[1].path)):
            obj = d.objects.get(mndn)
            members.append({
                "name": d.display(mndn),
                "kind": obj.kind if obj else "unresolved",
                "enabled": obj.enabled if obj else None,
                "path": m.path,
                "nested": m.nested,
                "via_primary_group": m.via_primary,
            })
        tree.append({
            "group": PRIVILEGED_GROUPS[key][0],
            "dn": d.objects[gndn].dn,
            "sid": d.objects[gndn].sid,
            "direct": sum(1 for m in members if not m["nested"]),
            "effective_accounts": sum(1 for m in members if m["kind"] in ("user", "computer", "gmsa")),
            "members": members,
        })
    return tree


def account_rows(result: ScanResult) -> list[dict]:
    d = result.directory
    counts: dict[str, int] = {}
    for f in result.findings:
        counts[f.dn.lower()] = counts.get(f.dn.lower(), 0) + 1
    runner = Runner(d, result.config)
    rows = []
    order = {"user": 0, "gmsa": 1, "computer": 2}
    for ndn in sorted(d.objects, key=lambda n: (order.get(d.objects[n].kind, 3), d.objects[n].name.lower())):
        obj = d.objects[ndn]
        if not obj.is_account:
            continue
        rows.append({
            "sam": obj.name,
            "dn": obj.dn,
            "kind": obj.kind,
            "enabled": obj.enabled,
            "privileged": runner.is_priv(obj),
            "last_logon": _date(obj.last_logon),
            "pwd_last_set": _date(obj.pwd_last_set),
            "created": _date(obj.created),
            "uac": obj.uac,
            "uac_flags": decode_uac(obj.uac) if obj.uac is not None else [],
            "sid": obj.sid,
            "findings": counts.get(obj.dn.lower(), 0),
        })
    return rows


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in reversed(SEVERITIES)}
    for f in findings:
        counts[f.severity] += 1
    return counts


def build_report(result: ScanResult) -> dict:
    d = result.directory
    kinds: dict[str, int] = {}
    for obj in d.objects.values():
        kinds[obj.kind] = kinds.get(obj.kind, 0) + 1
    return {
        "tool": "ldap-lint",
        "version": __version__,
        "as_of": result.config.as_of.strftime("%Y-%m-%d"),
        "settings": {
            "stale_days": result.config.stale_days,
            "priv_pwd_days": result.config.priv_pwd_days,
            "krbtgt_days": result.config.krbtgt_days,
        },
        "inputs": result.inputs,
        "objects": dict(sorted(kinds.items())),
        "severity_counts": severity_counts(result.findings),
        "checks": [{"id": c.id, "check": c.check, "title": c.title, "severity": c.severity, "rationale": c.rationale} for c in CHECKS],
        "findings": [f.to_dict() for f in result.findings],
        "privileged_groups": privileged_tree(d),
        "cycles": [[d.display(n) for n in loop] for loop in d.cycles],
        "accounts": account_rows(result),
        "warnings": result.warnings,
    }


def worst(findings: list[Finding]) -> str | None:
    return max((f.severity for f in findings), key=SEV_RANK.get, default=None)

